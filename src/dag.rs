use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use crate::error::{ErrorCode, MtcError};
use crate::manifest::Manifest;

/// Computes the deterministic Kahn topological schedule using raw UTF-8 min-heap tie-breaking.
///
/// Fails closed with `ERR_TASK_CYCLE` and a permutation-invariant canonical cycle witness
/// `[c_min, ..., c_min]` derived via iterative ascending `(node, next_neighbor_idx)` 3-color DFS.
pub fn topo_sort_lex(manifest: &Manifest) -> Result<Vec<String>, MtcError> {
    topo_sort_lex_inner(manifest, false, false)
}

/// Fault-injection variant (`mutants` feature): skips the `order.len() < tasks.len()` check after Kahn's loop.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn topo_sort_lex_mutant_skip_len_check(manifest: &Manifest) -> Result<Vec<String>, MtcError> {
    topo_sort_lex_inner(manifest, true, false)
}

/// Fault-injection variant (`mutants` feature): reverses DFS neighbor exploration order (descending instead of ascending).
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn topo_sort_lex_mutant_descending_dfs(manifest: &Manifest) -> Result<Vec<String>, MtcError> {
    topo_sort_lex_inner(manifest, false, true)
}

fn topo_sort_lex_inner(
    manifest: &Manifest,
    skip_len_check: bool,
    descending_dfs: bool,
) -> Result<Vec<String>, MtcError> {
    let n = manifest.tasks.len();
    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, task) in manifest.tasks.iter().enumerate() {
        if id_to_idx.insert(task.id.as_str(), idx).is_some() {
            return Err(MtcError::new(
                ErrorCode::DuplicateTaskId,
                format!("duplicate task id {:?}", task.id),
            ));
        }
    }

    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, task) in manifest.tasks.iter().enumerate() {
        in_degree[idx] = task.deps.len();
        for dep in &task.deps {
            let dep_idx = *id_to_idx.get(dep.as_str()).ok_or_else(|| {
                MtcError::new(
                    ErrorCode::UnknownDep,
                    format!("task {:?} references unknown dependency {:?}", task.id, dep),
                )
            })?;
            dependents[dep_idx].push(idx);
        }
    }

    let mut heap: BinaryHeap<Reverse<(&str, usize)>> = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            heap.push(Reverse((manifest.tasks[idx].id.as_str(), idx)));
        }
    }

    let mut order = Vec::with_capacity(n);
    let mut scheduled = vec![false; n];
    while let Some(Reverse((id, u))) = heap.pop() {
        scheduled[u] = true;
        order.push(id.to_owned());
        for &v in &dependents[u] {
            in_degree[v] = in_degree[v].saturating_sub(1);
            if in_degree[v] == 0 {
                heap.push(Reverse((manifest.tasks[v].id.as_str(), v)));
            }
        }
    }

    if !skip_len_check && order.len() < n {
        let witness = canonical_cycle_witness(manifest, &id_to_idx, &scheduled, descending_dfs)?;
        return Err(MtcError::task_cycle(witness));
    }

    Ok(order)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    White,
    Gray,
    Black,
}

fn canonical_cycle_witness(
    manifest: &Manifest,
    id_to_idx: &BTreeMap<&str, usize>,
    scheduled: &[bool],
    descending_dfs: bool,
) -> Result<Vec<String>, MtcError> {
    let mut remaining: Vec<usize> = (0..manifest.tasks.len())
        .filter(|&i| !scheduled[i])
        .collect();
    remaining.sort_by(|&a, &b| {
        manifest.tasks[a]
            .id
            .as_bytes()
            .cmp(manifest.tasks[b].id.as_bytes())
    });

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); manifest.tasks.len()];
    for &u in &remaining {
        let mut neighbors: Vec<usize> = manifest.tasks[u]
            .deps
            .iter()
            .filter_map(|d| id_to_idx.get(d.as_str()).copied())
            .filter(|&v| !scheduled[v])
            .collect();
        neighbors.sort_by(|&a, &b| {
            let ord = manifest.tasks[a]
                .id
                .as_bytes()
                .cmp(manifest.tasks[b].id.as_bytes());
            if descending_dfs { ord.reverse() } else { ord }
        });
        adj[u] = neighbors;
    }

    let mut color = vec![Color::White; manifest.tasks.len()];
    for &root in &remaining {
        if color[root] != Color::White {
            continue;
        }
        color[root] = Color::Gray;
        let mut frames: Vec<(usize, usize)> = vec![(root, 0)];
        let mut path: Vec<usize> = vec![root];

        while let Some((u, next_idx)) = frames.last_mut() {
            let u_node = *u;
            if *next_idx == adj[u_node].len() {
                color[u_node] = Color::Black;
                frames.pop();
                path.pop();
                continue;
            }
            let v = adj[u_node][*next_idx];
            *next_idx += 1;

            match color[v] {
                Color::Gray => {
                    if let Some(pos) = path.iter().position(|&node| node == v) {
                        let mut cycle: Vec<String> = path[pos..]
                            .iter()
                            .map(|&idx| manifest.tasks[idx].id.clone())
                            .collect();
                        let min_idx = cycle
                            .iter()
                            .enumerate()
                            .min_by(|(_, a), (_, b)| a.as_bytes().cmp(b.as_bytes()))
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                        cycle.rotate_left(min_idx);
                        if let Some(first) = cycle.first().cloned() {
                            cycle.push(first);
                        }
                        return Ok(cycle);
                    }
                }
                Color::White => {
                    color[v] = Color::Gray;
                    frames.push((v, 0));
                    path.push(v);
                }
                Color::Black => {}
            }
        }
    }

    Err(MtcError::new(
        ErrorCode::TaskCycle,
        "dependency cycle detected without extractable witness",
    ))
}
