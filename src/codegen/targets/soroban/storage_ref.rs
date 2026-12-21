// SPDX-License-Identifier: Apache-2.0

//! PROTOTYPE: storage-ref locals pointing at nested locations on Soroban.
//!
//! A local `T storage x = arr[i].f[k]` is kept as a *static shape* (the AST
//! chain) whose runtime parts (the indices / keys) are frozen into ordinary
//! codegen temps at the declaration. Every later use of `x` is rewritten back
//! into the full chain `arr[tmp0].f[tmp1]`, so the existing path model
//! (lower_storage_path / path_load / path_store) handles it unchanged.

use crate::codegen::cfg::{ControlFlowGraph, Instr};
use crate::codegen::expression::expression;
use crate::codegen::interface::TargetCodegen;
use crate::codegen::vartable::Vartable;
use crate::codegen::Options;
use crate::sema::ast::{self, Function, Namespace, RetrieveType, Type};
use solang_parser::pt;

use super::storage_path::is_descent_storage_expr;

/// Shape token: what the chain looks like, ignoring runtime index values.
#[derive(Debug, PartialEq)]
enum Step {
    Root(usize, usize),
    Field(usize),
    Index,
}

fn shape(e: &ast::Expression, out: &mut Vec<Step>) {
    match e {
        ast::Expression::StructMember { expr, field, .. } => {
            shape(expr, out);
            out.push(Step::Field(*field));
        }
        ast::Expression::Subscript { array, .. } => {
            shape(array, out);
            out.push(Step::Index);
        }
        ast::Expression::StorageVariable {
            contract_no,
            var_no,
            ..
        } => out.push(Step::Root(*contract_no, *var_no)),
        _ => out.push(Step::Root(usize::MAX, usize::MAX)),
    }
}

/// Rebuild a storage chain whose leaf is a registered ref local.
pub(crate) fn resolve_chain(e: &ast::Expression, vartab: &Vartable) -> Option<ast::Expression> {
    if vartab.storage_refs.is_empty() {
        return None;
    }
    match e {
        ast::Expression::Variable { var_no, .. } => vartab.storage_refs.get(var_no).cloned(),
        ast::Expression::StructMember {
            loc,
            ty,
            expr,
            field,
        } => resolve_chain(expr, vartab).map(|inner| ast::Expression::StructMember {
            loc: *loc,
            ty: ty.clone(),
            expr: Box::new(inner),
            field: *field,
        }),
        ast::Expression::Subscript {
            loc,
            ty,
            array_ty,
            array,
            index,
        } => resolve_chain(array, vartab).map(|inner| ast::Expression::Subscript {
            loc: *loc,
            ty: ty.clone(),
            array_ty: array_ty.clone(),
            array: Box::new(inner),
            index: index.clone(),
        }),
        _ => None,
    }
}

/// Rewrite the storage operands of `e` (one level deep) that go through a ref
/// local. Deeper occurrences are reached when `expression()` recurses.
pub(crate) fn resolve_shallow(e: &ast::Expression, vartab: &Vartable) -> Option<ast::Expression> {
    if vartab.storage_refs.is_empty() {
        return None;
    }
    match e {
        ast::Expression::Variable { .. }
        | ast::Expression::StructMember { .. }
        | ast::Expression::Subscript { .. } => resolve_chain(e, vartab),
        ast::Expression::StorageLoad { loc, ty, expr } => {
            resolve_chain(expr, vartab).map(|inner| ast::Expression::StorageLoad {
                loc: *loc,
                ty: ty.clone(),
                expr: Box::new(inner),
            })
        }
        ast::Expression::StorageArrayLength {
            loc,
            ty,
            array,
            elem_ty,
        } => resolve_chain(array, vartab).map(|inner| ast::Expression::StorageArrayLength {
            loc: *loc,
            ty: ty.clone(),
            array: Box::new(inner),
            elem_ty: elem_ty.clone(),
        }),
        ast::Expression::Builtin {
            loc,
            tys,
            kind,
            args,
        } => {
            let mut changed = false;
            let args = args
                .iter()
                .map(|a| match resolve_chain(a, vartab) {
                    Some(r) => {
                        changed = true;
                        r
                    }
                    None => a.clone(),
                })
                .collect();
            changed.then(|| ast::Expression::Builtin {
                loc: *loc,
                tys: tys.clone(),
                kind: *kind,
                args,
            })
        }
        ast::Expression::Assign { loc, ty, left, right }
            if !matches!(**left, ast::Expression::Variable { .. }) =>
        {
            resolve_chain(left, vartab).map(|l| ast::Expression::Assign {
                loc: *loc,
                ty: ty.clone(),
                left: Box::new(l),
                right: right.clone(),
            })
        }
        _ => None,
    }
}

/// Evaluate every index/key of `chain` once, into `slots` (created on first
/// use), and return the chain with those indices replaced by the temps.
#[allow(clippy::too_many_arguments)]
fn freeze(
    chain: &ast::Expression,
    slots: &mut Vec<usize>,
    next: &mut usize,
    cfg: &mut ControlFlowGraph,
    contract_no: usize,
    func: Option<&Function>,
    ns: &Namespace,
    vartab: &mut Vartable,
    opt: &Options,
    target: &dyn TargetCodegen,
) -> ast::Expression {
    match chain {
        ast::Expression::StructMember {
            loc,
            ty,
            expr,
            field,
        } => ast::Expression::StructMember {
            loc: *loc,
            ty: ty.clone(),
            expr: Box::new(freeze(
                expr, slots, next, cfg, contract_no, func, ns, vartab, opt, target,
            )),
            field: *field,
        },
        ast::Expression::Subscript {
            loc,
            ty,
            array_ty,
            array,
            index,
        } => {
            let base = freeze(
                array, slots, next, cfg, contract_no, func, ns, vartab, opt, target,
            );
            let idx_ty = index.ty();
            let val = expression(index, cfg, contract_no, func, ns, vartab, opt, target);
            if *next == slots.len() {
                slots.push(vartab.temp_name("ref_idx", &idx_ty));
            }
            let var_no = slots[*next];
            *next += 1;
            cfg.add(
                vartab,
                Instr::Set {
                    loc: pt::Loc::Codegen,
                    res: var_no,
                    expr: val,
                },
            );
            ast::Expression::Subscript {
                loc: *loc,
                ty: ty.clone(),
                array_ty: array_ty.clone(),
                array: Box::new(base),
                index: Box::new(ast::Expression::Variable {
                    loc: pt::Loc::Codegen,
                    ty: idx_ty,
                    var_no,
                }),
            }
        }
        other => other.clone(),
    }
}

fn root_of(e: &ast::Expression) -> &ast::Expression {
    match e {
        ast::Expression::StructMember { expr, .. } => root_of(expr),
        ast::Expression::Subscript { array, .. } => root_of(array),
        other => other,
    }
}

/// `T storage x = <init>` (or `x = <init>` when x is already a ref local).
/// Returns false if `init` is not a nested storage location (old path applies).
#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_ref(
    var_no: usize,
    var_ty: &Type,
    init: &ast::Expression,
    cfg: &mut ControlFlowGraph,
    contract_no: usize,
    func: Option<&Function>,
    ns: &Namespace,
    vartab: &mut Vartable,
    opt: &Options,
    target: &dyn TargetCodegen,
) -> bool {
    if !matches!(var_ty, Type::StorageRef(..)) {
        return false;
    }
    let init = resolve_chain(init, vartab).unwrap_or_else(|| init.clone());
    let existing = vartab.storage_ref_slots.get(&var_no).cloned();
    if !is_descent_storage_expr(&init) {
        if existing.is_some() {
            unimplemented!("prototype: storage ref re-pointed from a nested location to a top-level one");
        }
        return false;
    }

    if let Some(old) = vartab.storage_refs.get(&var_no) {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        shape(old, &mut a);
        shape(&init, &mut b);
        if a != b {
            // In the real implementation this is a sema diagnostic.
            unimplemented!("prototype: storage ref re-pointed to a location of a different shape");
        }
    }

    let mut slots = existing.unwrap_or_default();
    let mut next = 0;
    let frozen = freeze(
        &init, &mut slots, &mut next, cfg, contract_no, func, ns, vartab, opt, target,
    );

    // Keep the variable itself defined (holds the root slot) so nothing reads garbage.
    let root = expression(root_of(&frozen), cfg, contract_no, func, ns, vartab, opt, target);
    cfg.add(
        vartab,
        Instr::Set {
            loc: pt::Loc::Codegen,
            res: var_no,
            expr: root,
        },
    );

    vartab.storage_refs.insert(var_no, frozen);
    vartab.storage_ref_slots.insert(var_no, slots);
    true
}
