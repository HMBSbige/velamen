//! Measured on Windows 11 build 26300 with DLLs that log `DllMain`:
//!
//! - **Initialization** is the depth-first post-order of static imports in import table
//!   order: `a → [b, c]`, `b → d`, `c → d` initializes `d, b, c, a`. A cycle is cut where
//!   the search meets a module already on the path: `a ⇄ b` loaded through `a` initializes
//!   `b, a`.
//! - **`FreeLibrary`** detaches the released module first, then each dependency in import
//!   order as soon as nothing that stays loaded depends on it: the diamond detaches
//!   `a, b, c, d`, not the reverse of its initialization. A cycle is released as a unit once
//!   nothing outside holds it, its modules in reverse initialization order whichever was
//!   released. A failed initialization detaches the failing module, then the dependencies
//!   initialized for it, in the same order.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;

/// Detach order of `set` (which nothing outside it depends on) when `start` is released:
/// every member of `set` once, and nothing else.
///
/// Replays the loader's recursive release: detach a module (a whole cycle at once, in reverse
/// `initialized` order), then walk its imports in order, dropping one reference each, and
/// recurse into an import as soon as its last holder is gone, before the next import. Each
/// walk starts at a member that nothing left in the set holds: `start` if it is one, else the
/// first; walks repeat until every member is emitted.
pub(crate) fn release_order<'g, N>(
    start: N,
    set: &BTreeSet<N>,
    successors: impl Fn(N) -> &'g [N],
    initialized: impl Fn(N) -> u64,
) -> Vec<N>
where
    N: Copy + Ord + Hash + 'g,
{
    let component = components(set, &successors);
    // References into each component from other components of the set.
    let mut holders: HashMap<usize, usize> = HashMap::new();
    for &node in set {
        for &child in successors(node) {
            if let (Some(from), Some(&to)) = (component.get(&node), component.get(&child))
                && *from != to
            {
                *holders.entry(to).or_default() += 1;
            }
        }
    }
    let mut order = Vec::with_capacity(set.len());
    let mut emitted = HashSet::new();
    let mut preferred = Some(start);
    loop {
        let entry = preferred
            .take()
            .into_iter()
            .chain(set.iter().copied())
            .filter(|node| !emitted.contains(node))
            .find_map(|node| {
                let &own = component.get(&node)?;
                holders
                    .get(&own)
                    .is_none_or(|&count| count == 0)
                    .then_some((node, own))
            });
        let Some((entry, own)) = entry else { break };
        // Frames: the members of a released component, the member being walked and the
        // position in its imports.
        let mut frames = vec![(
            release_component(
                entry,
                own,
                &component,
                &successors,
                &initialized,
                &mut emitted,
                &mut order,
            ),
            0,
            0,
        )];
        while let Some((members, member, import)) = frames.last_mut() {
            let Some(&node) = members.get(*member) else {
                frames.pop();
                continue;
            };
            let Some(&child) = successors(node).get(*import) else {
                *member += 1;
                *import = 0;
                continue;
            };
            *import += 1;
            if emitted.contains(&child) {
                continue;
            }
            // Outside the set, `child` has no component.
            if let Some(&c) = component.get(&child)
                && let Some(count) = holders.get_mut(&c)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    let members = release_component(
                        child,
                        c,
                        &component,
                        &successors,
                        &initialized,
                        &mut emitted,
                        &mut order,
                    );
                    frames.push((members, 0, 0));
                }
            }
        }
    }
    // The components form a DAG, so one is always free until all are emitted.
    debug_assert_eq!(order.len(), set.len(), "a member of the set was left out");
    order
}

/// Emits the members of component `own`, which `entry` belongs to.
fn release_component<'g, N>(
    entry: N,
    own: usize,
    component: &HashMap<N, usize>,
    successors: &impl Fn(N) -> &'g [N],
    initialized: &impl Fn(N) -> u64,
    emitted: &mut HashSet<N>,
    order: &mut Vec<N>,
) -> Vec<N>
where
    N: Copy + Ord + Hash + 'g,
{
    let mut members = Vec::new();
    let mut stack = vec![entry];
    while let Some(node) = stack.pop() {
        if !emitted.insert(node) {
            continue;
        }
        members.push(node);
        stack.extend(
            successors(node)
                .iter()
                .rev()
                .filter(|&&c| component.get(&c) == Some(&own) && !emitted.contains(&c)),
        );
    }
    members.sort_by_key(|&m| Reverse(initialized(m)));
    order.extend_from_slice(&members);
    members
}

/// Strongly connected components of the subgraph on `set`, numbered arbitrarily.
pub(crate) fn components<'g, N>(
    set: &BTreeSet<N>,
    successors: &impl Fn(N) -> &'g [N],
) -> HashMap<N, usize>
where
    N: Copy + Ord + Hash + 'g,
{
    let reach = |from: N| {
        let mut seen = BTreeSet::from([from]);
        let mut stack = vec![from];
        while let Some(node) = stack.pop() {
            for &child in successors(node) {
                if set.contains(&child) && seen.insert(child) {
                    stack.push(child);
                }
            }
        }
        seen
    };
    let reachable: HashMap<N, BTreeSet<N>> = set.iter().map(|&n| (n, reach(n))).collect();
    let mut component = HashMap::new();
    let mut next = 0;
    for &node in set {
        if component.contains_key(&node) {
            continue;
        }
        for &other in reachable.get(&node).into_iter().flatten() {
            if reachable
                .get(&other)
                .is_some_and(|back| back.contains(&node))
            {
                component.insert(other, next);
            }
        }
        next += 1;
    }
    component
}

#[cfg(test)]
mod tests {
    use super::*;

    struct G(Vec<Vec<usize>>);

    impl G {
        fn succ<'g>(&'g self) -> impl Fn(usize) -> &'g [usize] + 'g {
            |n| self.0.get(n).map_or(&[][..], Vec::as_slice)
        }
    }

    const A: usize = 0;
    const B: usize = 1;
    const C: usize = 2;
    const D: usize = 3;
    const X: usize = 4;

    fn set(nodes: &[usize]) -> BTreeSet<usize> {
        nodes.iter().copied().collect()
    }

    /// Releases `start` of the modules `nodes`, which initialized in the order `init`.
    fn release(g: &G, start: usize, nodes: &[usize], init: &[usize]) -> Vec<usize> {
        let rank = |n| {
            init.iter()
                .position(|&m| m == n)
                .map_or(u64::MAX, |i| i as u64)
        };
        release_order(start, &set(nodes), g.succ(), rank)
    }

    #[test]
    fn release_follows_the_dropping_reference_counts() {
        let g = G(vec![vec![B, C], vec![D], vec![D], vec![]]);
        let init = [D, B, C, A];
        assert_eq!(release(&g, A, &[A, B, C, D], &init), [A, B, C, D]);
        // d stays when something outside the set still holds it.
        assert_eq!(release(&g, A, &[A, B, C], &init), [A, B, C]);
    }

    #[test]
    fn release_recurses_before_the_next_import() {
        // a → [b, c], b → [c, x]: b's release leaves c held by a, so x goes before c.
        let g = G(vec![vec![B, C], vec![C, X], vec![], vec![], vec![]]);
        assert_eq!(release(&g, A, &[A, B, C, X], &[C, X, B, A]), [A, B, X, C]);
    }

    #[test]
    fn cycles_are_released_as_a_unit() {
        let g = G(vec![vec![B], vec![A]]);
        assert_eq!(release(&g, A, &[A, B], &[B, A]), [A, B]);
        assert_eq!(release(&g, B, &[A, B], &[A, B]), [B, A]);
        // Measured: loaded through a (initializing b, a), released through b: a, b.
        assert_eq!(release(&g, B, &[A, B], &[B, A]), [A, B]);
        let g = G(vec![vec![B], vec![C], vec![A]]);
        assert_eq!(release(&g, A, &[A, B, C], &[C, B, A]), [A, B, C]);
        // x → a, a ⇄ b, b → d: the cycle goes once x is gone, then d.
        let g = G(vec![vec![B], vec![A, D], vec![], vec![], vec![A]]);
        assert_eq!(release(&g, X, &[X, A, B, D], &[D, B, A, X]), [X, A, B, D]);
    }

    #[test]
    fn release_covers_unreachable_parts() {
        let g = G(vec![vec![], vec![C], vec![]]);
        assert_eq!(release(&g, A, &[A, B, C], &[A]), [A, B, C]);
        // c → b: b waits for c, whichever comes first in the set.
        let g = G(vec![vec![], vec![], vec![B]]);
        assert_eq!(release(&g, A, &[A, B, C], &[A]), [A, C, B]);
    }

    #[test]
    fn release_emits_only_the_set() {
        // x → b and c → b with x outside the set: c goes first, and x's import of b is not
        // one of the set's.
        let g = G(vec![vec![], vec![], vec![B], vec![], vec![B]]);
        assert_eq!(release(&g, X, &[B, C], &[B, X]), [C, B]);
        // a ⇄ b, which x does not lead to, initialized a, b.
        let g = G(vec![vec![B], vec![A], vec![], vec![], vec![]]);
        assert_eq!(release(&g, X, &[A, B], &[A, B]), [B, A]);
    }
}
