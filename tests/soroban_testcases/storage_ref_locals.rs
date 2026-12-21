// SPDX-License-Identifier: Apache-2.0

// PROTOTYPE tests: local storage references to nested locations.

use crate::build_solidity;
use soroban_sdk::{IntoVal, TryFromVal, Val};

fn u64_of(env: &soroban_sdk::Env, v: Val) -> u64 {
    u64::try_from_val(env, &v).unwrap()
}

#[test]
fn storage_ref_locals() {
    let runtime = build_solidity(
        r#"
        contract C {
            uint64[][] arr;
            struct S { uint64 a; uint64[] tags; }
            S s;
            struct D { uint64 a; uint64[] b; }
            mapping(uint64 => D) m;
            S[] items;
            mapping(uint64 => mapping(uint64 => uint64[])) mm;

            function setup() public {
                arr.push(); arr.push();
                arr[0].push(10); arr[0].push(20);
                arr[1].push(30);
                items.push(); items.push();
            }

            // array element alias: push + write + read through x
            function arr_alias() public returns (uint64) {
                uint64[] storage x = arr[0];
                x.push(99);
                x[0] = x[0] + 1;   // 11
                x[1] += 5;         // 25
                return uint64(arr[0].length) * 1000 + arr[0][0] + arr[0][1] + arr[0][2];
            }

            // index is evaluated once, at the declaration
            function index_frozen() public returns (uint64) {
                uint64 i = 0;
                uint64[] storage x = arr[i];
                i = 1;
                x.push(7);
                return uint64(arr[0].length) * 10 + uint64(arr[1].length);
            }

            // struct field alias (was miscompiled)
            function field_alias() public returns (uint64) {
                uint64[] storage t = s.tags;
                t.push(5); t.push(6);
                return uint64(s.tags.length) * 100 + s.tags[1];
            }

            // mapping element alias, incl. missing key
            function map_alias() public returns (uint64) {
                D storage e = m[2];
                e.a = 5;
                e.a += 1;
                return m[2].a;
            }

            // conditional re-pointing, same shape
            function cond(bool c) public returns (uint64) {
                uint64[] storage y = arr[0];
                if (c) { y = arr[1]; }
                y.push(42);
                return uint64(arr[0].length) * 10 + uint64(arr[1].length);
            }

            // ref built from a ref; struct element of an array
            function ref_of_ref(uint64 i) public returns (uint64) {
                S storage it = items[i];
                it.a = 77;
                uint64[] storage tg = it.tags;
                tg.push(3);
                return items[i].a * 10 + uint64(items[i].tags.length);
            }

            // map of map of array
            function map_map(uint64 a, uint64 b) public returns (uint64) {
                uint64[] storage r = mm[a][b];
                r.push(8); r.push(9);
                delete r[0];
                return uint64(mm[a][b].length) * 100 + mm[a][b][0] * 10 + mm[a][b][1];
            }

            // copying out of a ref is a copy (rule 1)
            function copy_is_copy() public returns (uint64) {
                uint64[] storage x = arr[1];
                uint64[] memory c = x;
                c[0] = 1000;
                return arr[1][0];
            }
        }
        "#,
        |_| {},
    );

    let addr = runtime.contracts.last().unwrap();
    let env = &runtime.env;
    let call = |f: &str, args: Vec<Val>| u64_of(env, runtime.invoke_contract(addr, f, args));

    runtime.invoke_contract(addr, "setup", vec![]);
    // arr = [[11,25,99],[30]]
    assert_eq!(call("arr_alias", vec![]), 3000 + 11 + 25 + 99);
    // arr = [[11,25,99,7],[30]]
    assert_eq!(call("index_frozen", vec![]), 41);
    assert_eq!(call("field_alias", vec![]), 206);
    assert_eq!(call("map_alias", vec![]), 6);
    // false -> arr[0] gets 42 (len 5); true -> arr[1] gets 42 (len 2)
    assert_eq!(call("cond", vec![false.into_val(env)]), 51);
    assert_eq!(call("cond", vec![true.into_val(env)]), 52);
    assert_eq!(call("ref_of_ref", vec![1_u64.into_val(env)]), 771);
    assert_eq!(call("copy_is_copy", vec![]), 30);
}

#[test]
fn map_direct_baseline() {
    let runtime = build_solidity(
        r#"
        contract C {
            struct D { uint64 a; uint64[] b; }
            mapping(uint64 => D) m;
            function only_a() public returns (uint64) { m[2].a = 5; return m[2].a; }
            function only_b() public returns (uint64) { m[3].b.push(2); return uint64(m[3].b.length); }
            function ref_a() public returns (uint64) { D storage e = m[4]; e.a = 5; return m[4].a; }
            function only_ab() public returns (uint64) { m[6].a = 5; m[6].b.push(2); return uint64(m[6].b.length); }
            function ref_ab() public returns (uint64) { D storage e = m[7]; e.a = 5; e.b.push(2); return uint64(m[7].b.length); }
            mapping(uint64 => mapping(uint64 => uint64[])) mm;
            function mm_direct() public returns (uint64) { mm[3][4].push(8); return uint64(mm[3][4].length); }
            function mm_ref() public returns (uint64) { uint64[] storage r = mm[5][6]; r.push(8); return uint64(mm[5][6].length); }
            function ref_b() public returns (uint64) { D storage e = m[5]; e.b.push(2); return uint64(m[5].b.length); }
        }
        "#,
        |_| {},
    );
    let addr = runtime.contracts.last().unwrap();
    for f in ["only_a", "only_b", "ref_a", "ref_b", "only_ab", "ref_ab", "mm_direct", "mm_ref"] {
        let args: soroban_sdk::Vec<Val> = soroban_sdk::vec![&runtime.env];
        let r = runtime.env.try_invoke_contract::<Val, soroban_sdk::Error>(
            addr,
            &soroban_sdk::Symbol::new(&runtime.env, f),
            args,
        );
        println!("RESULT {f}: {:?}", r.map(|v| v.map(|v| u64_of(&runtime.env, v))));
    }
}
