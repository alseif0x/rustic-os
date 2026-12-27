// SPDX-License-Identifier: Apache-2.0
//! Random work on branches and on the live tree at the same time.
//!
//! The expected result of each merge is worked out here from what the trees look like from the
//! outside, without looking at how the file system got there. Every run is reproducible: a
//! failure names the seed and the step. `RUSTICFS_MODEL_SEEDS=59..60` repeats just that one, and
//! a wider range makes a longer campaign.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::thread;

use rustic_rusticfs::{
    BranchState, Conflict, ConflictReason, Error, FileKind, MergeOutcome, TreePath, TreeRef,
};

use crate::view::{Fs, Node, Tree, join, new_fs, tree};

const SCOPE: &str = "/w";
const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[derive(Debug)]
enum Op {
    Create(String),
    Mkdir(String),
    Write(String, u64, Vec<u8>),
    Truncate(String, u64),
    Unlink(String),
    Rmdir(String),
    Rename(String, String),
    Hardlink(String, String),
    Symlink(String, String),
}

impl Op {
    /// Picks something to do, most of the time with paths of `known` so that it succeeds.
    fn random(rng: &mut Rng, known: &Tree) -> Self {
        let paths: Vec<&String> = known.keys().collect();
        let folders: Vec<&String> = known
            .iter()
            .filter(|(_, node)| node.stat.kind == FileKind::Directory)
            .map(|(path, _)| path)
            .collect();
        let old = |rng: &mut Rng| (*rng.pick(&paths)).clone();
        let new = |rng: &mut Rng| join(rng.pick(&folders), rng.pick(&NAMES));
        let size = |rng: &mut Rng| rng.below(9000) as u64;
        match rng.below(100) {
            0..=13 => Self::Create(new(rng)),
            14..=21 => Self::Mkdir(new(rng)),
            22..=49 => {
                let data = vec![rng.next() as u8; 1 + rng.below(6000)];
                Self::Write(old(rng), size(rng), data)
            }
            50..=55 => Self::Truncate(old(rng), size(rng)),
            56..=67 => Self::Unlink(old(rng)),
            68..=74 => Self::Rmdir(old(rng)),
            75..=92 => Self::Rename(old(rng), new(rng)),
            93..=96 => Self::Hardlink(old(rng), new(rng)),
            _ => Self::Symlink(new(rng), old(rng)),
        }
    }

    fn apply(&self, fs: &mut Fs, on: TreeRef, tick: u64) -> Result<(), Error> {
        let at = |path| TreePath::new(on, path);
        match self {
            Self::Create(path) => fs.create_file(at(path), tick).map(drop),
            Self::Mkdir(path) => fs.mkdir(at(path), tick).map(drop),
            Self::Write(path, offset, data) => fs.write_at(at(path), *offset, data, tick).map(drop),
            Self::Truncate(path, size) => fs.truncate(at(path), *size, tick),
            Self::Unlink(path) => fs.unlink(at(path), tick),
            Self::Rmdir(path) => fs.rmdir(at(path), tick),
            Self::Rename(old, new) => fs.rename(at(old), new, tick),
            Self::Hardlink(old, new) => fs.hardlink(at(old), new, tick).map(drop),
            Self::Symlink(path, target) => fs.symlink(at(path), target, tick).map(drop),
        }
    }
}

fn start() -> Fs {
    let mut fs = new_fs(2048);
    for folder in [SCOPE, "/w/a", "/w/b", "/o"] {
        fs.mkdir(folder, 1).expect("mkdir");
    }
    for file in ["/w/c", "/w/a/c", "/w/a/d", "/w/b/c", "/o/c"] {
        fs.create_file(file, 1).expect("create");
        fs.write_at(file, 0, file.as_bytes(), 1).expect("write");
    }
    fs
}

/// The seeds to try instead of the usual ones, as `first..end`.
fn chosen_seeds() -> Option<Range<u64>> {
    let text = std::env::var("RUSTICFS_MODEL_SEEDS").ok()?;
    let range = text.split_once("..").and_then(|(first, end)| {
        let bounds = (first.parse().ok()?, end.parse().ok()?);
        Some(bounds.0..bounds.1)
    });
    Some(range.expect("RUSTICFS_MODEL_SEEDS looks like 1..500"))
}

/// Runs `simulate` with many seeds on all processors and adds up what happened. `None` if the
/// seeds were chosen by hand, because then nothing says that every case has to come up.
fn campaign(usual: u64, simulate: impl Fn(u64, &mut Tally) + Sync) -> Option<Tally> {
    let chosen = chosen_seeds();
    let seeds = chosen.clone().unwrap_or(1..usual + 1);
    let threads = thread::available_parallelism().map_or(1, usize::from) as u64;
    let tallies: Vec<Tally> = thread::scope(|scope| {
        let (simulate, seeds) = (&simulate, &seeds);
        let share = move |thread: u64| {
            let mut tally = Tally::default();
            for seed in seeds.clone().filter(|seed| seed % threads == thread) {
                simulate(seed, &mut tally);
            }
            tally
        };
        let running: Vec<_> = (0..threads)
            .map(|thread| scope.spawn(move || share(thread)))
            .collect();
        let finished = running.into_iter().map(|thread| thread.join());
        finished.map(|tally| tally.expect("simulation")).collect()
    });
    let mut total = Tally::default();
    for (what, times) in tallies.into_iter().flatten() {
        *total.entry(what).or_default() += times;
    }
    chosen.is_none().then_some(total)
}

/// How many times each kind of thing happened.
type Tally = BTreeMap<String, u64>;

#[test]
fn a_branch_behaves_exactly_like_the_live_tree() {
    let tally = campaign(30, |seed, tally| {
        let mut rng = Rng::new(seed);
        let mut plain = start();
        // Takes the generation that creating the branch takes in the other volume.
        plain.snapshot_create("pad", 1).expect("snapshot");
        let mut branched = start();
        let on = TreeRef::Branch(branched.branch_create("/", 1).expect("create").id);
        let untouched = tree(&branched, TreeRef::Live, "/");
        for step in 0..150 {
            let op = Op::random(&mut rng, &tree(&plain, TreeRef::Live, "/"));
            let expected = op.apply(&mut plain, TreeRef::Live, step);
            let result = op.apply(&mut branched, on, step);
            assert_eq!(result, expected, "seed {seed}, step {step}: {op:?}");
            *tally.entry(format!("{result:?}")).or_default() += 1;
        }
        let expected = tree(&plain, TreeRef::Live, "/");
        assert_eq!(tree(&branched, on, "/"), expected, "seed {seed}");
        assert_eq!(tree(&branched, TreeRef::Live, "/"), untouched);
        plain.fsck().expect("fsck");
        branched.fsck().expect("fsck");
    });
    if let Some(tally) = tally {
        assert!(tally["Ok(())"] > 1000, "{tally:?}");
        assert!(tally.len() > 5, "{tally:?}");
    }
}

/// A tree by inode number, which stays the same when things are moved around.
struct View {
    names: BTreeMap<(u64, String), u64>,
    nodes: BTreeMap<u64, Node>,
    paths: BTreeMap<u64, Vec<String>>,
}

impl View {
    fn of(tree: &Tree) -> Self {
        let mut view = Self {
            names: BTreeMap::new(),
            nodes: BTreeMap::new(),
            paths: BTreeMap::new(),
        };
        for (path, node) in tree {
            let ino = node.stat.ino;
            view.nodes.insert(ino, node.clone());
            view.paths.entry(ino).or_default().push(path.clone());
            if let Some((folder, name)) = path.rsplit_once('/')
                && let Some(folder) = tree.get(if folder.is_empty() { "/" } else { folder })
                && !name.is_empty()
            {
                view.names.insert((folder.stat.ino, name.to_string()), ino);
            }
        }
        view
    }

    fn is_folder(&self, ino: u64) -> bool {
        let node = self.nodes.get(&ino);
        node.is_some_and(|node| node.stat.kind == FileKind::Directory)
    }

    /// Changes whenever anything about the object does.
    fn version(&self, ino: u64) -> Option<u64> {
        self.nodes.get(&ino).map(|node| node.stat.generation)
    }

    fn data(&self, ino: u64) -> Option<&[u8]> {
        self.nodes.get(&ino).map(|node| &node.data[..])
    }

    fn names_of(&self, ino: u64) -> Vec<&(u64, String)> {
        let names = self.names.iter();
        names
            .filter(|(_, i)| **i == ino)
            .map(|(name, _)| name)
            .collect()
    }
}

/// The three trees an operation starts from.
struct Sides {
    /// Seen from the folder of the branch.
    from: View,
    to: View,
    /// The whole live tree.
    onto: View,
}

impl Sides {
    fn is_folder(&self, ino: u64) -> bool {
        [&self.from, &self.to, &self.onto]
            .iter()
            .any(|view| view.is_folder(ino))
    }

    /// Whether the branch left other data in the file. One it no longer sees may still have a
    /// name outside its folder, and then it keeps the data it has there.
    fn rewritten(&self, ino: u64) -> bool {
        self.to.data(ino).is_some() && self.from.data(ino) != self.to.data(ino)
    }

    fn modified(&self, ino: u64) -> bool {
        let [from, to] = [&self.from, &self.to].map(|view| {
            let node = view.nodes.get(&ino);
            node.map(|node| node.stat.modified_tick)
        });
        from != to
    }

    /// Whether the file had other names outside the folder of the branch. From here it is not
    /// possible to tell everything that happened to it.
    fn partly_hidden(&self, ino: u64) -> bool {
        [&self.from, &self.to].iter().any(|view| {
            let node = view.nodes.get(&ino);
            node.is_some_and(|node| node.stat.links as usize != view.names_of(ino).len())
        })
    }

    /// The data of a partly hidden file is still one of the two versions there were.
    fn check_hidden(&self, ino: u64, result: &View) {
        if let Some(data) = result.data(ino) {
            let known = [&self.to, &self.onto].map(|view| view.data(ino));
            assert!(known.contains(&Some(data)), "data of inode {ino}");
        }
    }

    fn changed_by_branch(&self, ino: u64) -> bool {
        self.from.version(ino) != self.to.version(ino)
    }

    /// Both sides did something to this object, and not the same.
    fn disputed(&self, ino: u64) -> bool {
        self.changed_by_branch(ino)
            && self.from.version(ino) != self.onto.version(ino)
            && self.to.version(ino) != self.onto.version(ino)
    }

    fn files(&self) -> BTreeSet<u64> {
        [&self.from, &self.to, &self.onto]
            .iter()
            .flat_map(|view| view.nodes.keys().copied())
            .filter(|ino| !self.is_folder(*ino))
            .collect()
    }

    fn names<'a>(&'a self, result: &'a View) -> BTreeSet<&'a (u64, String)> {
        [&self.from, &self.to, &self.onto, result]
            .iter()
            .flat_map(|view| view.names.keys())
            .collect()
    }

    /// Checks a merge or an undo that went through.
    fn check_merged(&self, result: &View) {
        for ino in self.files() {
            if self.partly_hidden(ino) {
                self.check_hidden(ino, result);
                continue;
            }
            assert!(!self.disputed(ino), "a change to inode {ino} was lost");
            if let Some(data) = result.data(ino) {
                let source = if self.rewritten(ino) {
                    &self.to
                } else {
                    &self.onto
                };
                assert!(Some(data) == source.data(ino), "data of inode {ino}");
            }
        }
        for name in self.names(result) {
            let [from, to, onto, now] =
                [&self.from, &self.to, &self.onto, result].map(|view| view.names.get(name));
            let expected = if from == to { onto } else { to };
            assert!(
                now == expected || self.is_unrelated(from, to, onto, now),
                "{name:?} was {from:?}, became {to:?} and {onto:?}, and is now {now:?}"
            );
        }
    }

    /// The branch removed something from a name that by then belonged to something else.
    fn is_unrelated(
        &self,
        from: Option<&u64>,
        to: Option<&u64>,
        onto: Option<&u64>,
        now: Option<&u64>,
    ) -> bool {
        let folder = [from, onto]
            .into_iter()
            .flatten()
            .any(|ino| self.is_folder(*ino));
        to.is_none() && now == onto && folder
    }

    /// Checks a refresh: files the branch changed are as in the branch, the rest as in the
    /// live tree.
    fn check_refreshed(&self, result: &View, settled: &[Conflict]) {
        let files = self.files();
        let ours = |ino: Option<&u64>| {
            ino.is_some_and(|&ino| {
                files.contains(&ino) && self.changed_by_branch(ino) && !self.partly_hidden(ino)
            })
        };
        for &ino in &files {
            if self.partly_hidden(ino) {
                self.check_hidden(ino, result);
                continue;
            }
            if !self.changed_by_branch(ino) {
                if let Some(data) = result.data(ino) {
                    assert!(Some(data) == self.onto.data(ino), "data of inode {ino}");
                }
                continue;
            }
            // A name goes out of sight with its folder if the live tree moved that elsewhere.
            let in_sight = |name: &&(u64, String)| result.nodes.contains_key(&name.0);
            let [ours, theirs] = [&self.to, &self.onto].map(|view| view.names_of(ino));
            let (seen, unseen): (Vec<_>, Vec<_>) = ours.into_iter().partition(in_sight);
            assert_eq!(result.names_of(ino), seen, "inode {ino}");
            for (folder, name) in unseen {
                assert!(self.onto.is_folder(*folder), "inode {ino} lost {name:?}");
            }
            if let Some(node) = result.nodes.get(&ino) {
                let deleted_folder =
                    |f| self.from.nodes.contains_key(&f) && !self.to.nodes.contains_key(&f);
                let elsewhere = theirs
                    .iter()
                    .filter(|name| !in_sight(name) && !deleted_folder(name.0))
                    .count();
                let links = node.stat.links as usize;
                assert_eq!(links, seen.len() + elsewhere, "links of inode {ino}");
            }
            if self.to.data(ino).is_some() {
                let newest = self.onto.data(ino).filter(|_| !self.rewritten(ino));
                let expected = newest.or(self.to.data(ino));
                // The branch may have written the same bytes that were already there.
                let kept = self.modified(ino) && result.data(ino) == self.to.data(ino);
                assert!(result.data(ino) == expected || kept, "data of inode {ino}");
            }
            if self.disputed(ino) {
                let mut paths = [&self.to, &self.from]
                    .into_iter()
                    .filter_map(|view| view.paths.get(&ino))
                    .flatten();
                assert!(
                    paths.any(|path| settled.iter().any(|conflict| conflict.path == *path)),
                    "nobody was told about inode {ino}: {settled:?}"
                );
            }
        }
        for name in self.names(result) {
            if !result.nodes.contains_key(&name.0) {
                // Either outside the folder of the branch, or a folder that is gone.
                continue;
            }
            let [from, to, onto, now] =
                [&self.from, &self.to, &self.onto, result].map(|view| view.names.get(name));
            let expected = if ours(to) || from != to {
                to
            } else if ours(onto) {
                None
            } else {
                onto
            };
            let mut objects = [to, onto].into_iter().flatten();
            let unclear = objects.any(|ino| files.contains(ino) && self.partly_hidden(*ino));
            assert!(
                now == expected
                    || (!ours(onto) && self.is_unrelated(from, to, onto, now))
                    || (unclear && (now == to || now.is_none())),
                "{name:?} was {from:?}, became {to:?} and {onto:?}, and is now {now:?}"
            );
        }
    }

    /// A conflict needs a reason: something in the folder that both sides touched. Only moving
    /// the folder, or part of it, somewhere else can get in the way on its own.
    fn check_conflicts(&self, found: &[Conflict]) {
        assert!(!found.is_empty());
        let moved_away = |conflict: &Conflict| {
            let reason = conflict.reason;
            reason == ConflictReason::ScopeMoved || reason == ConflictReason::OutsideScope
        };
        // What the branch only shows at the end had a name outside its folder all along.
        let mut objects = self.from.nodes.keys().chain(self.to.nodes.keys());
        assert!(
            found.iter().all(moved_away)
                || objects.any(|&ino| {
                    self.changed_by_branch(ino) && self.from.version(ino) != self.onto.version(ino)
                }),
            "no reason for {found:?}"
        );
    }
}

struct World<'a> {
    fs: Fs,
    rng: Rng,
    tick: u64,
    tally: &'a mut Tally,
}

impl World<'_> {
    fn count(&mut self, what: &str, conflicts: &[Conflict]) {
        *self.tally.entry(what.to_string()).or_default() += 1;
        for conflict in conflicts {
            let reason = format!("{what}: {:?}", conflict.reason);
            *self.tally.entry(reason).or_default() += 1;
        }
    }

    /// The trees of a branch below its folder: where it started and where it is.
    fn ends(&self, id: u64) -> [Tree; 2] {
        let scope = self.fs.branch_info(id).expect("info").scope;
        [TreeRef::BranchBase(id), TreeRef::Branch(id)].map(|on| tree(&self.fs, on, &scope))
    }

    fn live(&self) -> Tree {
        tree(&self.fs, TreeRef::Live, "/")
    }

    fn pick(&mut self, state: BranchState) -> Option<u64> {
        let mut ids = self.fs.branch_ids();
        ids.retain(|id| self.fs.branch_info(*id).expect("info").state == state);
        (!ids.is_empty()).then(|| *self.rng.pick(&ids))
    }

    fn step(&mut self) {
        self.tick += 1;
        let tick = self.tick;
        match self.rng.below(100) {
            0..=39 => {
                let live = self.live();
                let op = Op::random(&mut self.rng, &live);
                let _ = op.apply(&mut self.fs, TreeRef::Live, tick);
            }
            40..=76 => {
                if let Some(id) = self.pick(BranchState::Open) {
                    let [_, head] = self.ends(id);
                    let op = Op::random(&mut self.rng, &head);
                    let _ = op.apply(&mut self.fs, TreeRef::Branch(id), tick);
                }
            }
            77..=82 => {
                let live = self.live();
                if self.fs.branch_ids().len() < 4 {
                    let scope = *self.rng.pick(&[SCOPE, SCOPE, "/w/a", "/"]);
                    if live.contains_key(scope) {
                        let _ = self.fs.branch_create(scope, tick);
                    }
                }
                assert_eq!(self.live(), live);
            }
            83..=88 => {
                if let Some(id) = self.pick(BranchState::Open) {
                    self.refresh(id);
                }
            }
            89..=94 => {
                if let Some(id) = self.pick(BranchState::Open) {
                    self.merge(id);
                }
            }
            95..=97 => {
                if let Some(id) = self.pick(BranchState::Merged) {
                    self.undo(id);
                }
            }
            _ => {
                let state = [BranchState::Open, BranchState::Merged][self.rng.below(2)];
                if let Some(id) = self.pick(state) {
                    let live = self.live();
                    self.fs.branch_drop(id).expect("drop");
                    assert_eq!(self.live(), live);
                }
            }
        }
    }

    fn merge(&mut self, id: u64) {
        let live = self.live();
        let ends = self.ends(id);
        let scope = self.fs.branch_info(id).expect("info").scope;
        let reviewed = self.fs.branch_info(id).expect("info").generation;
        let outcome = self
            .fs
            .branch_merge(id, reviewed, self.tick)
            .expect("merge");
        if !self.check(id, &live, &ends, &outcome, "merged") {
            return;
        }
        let [from, to] = ends;
        let now = self.live();
        let below = |all: &Tree| -> Tree {
            let inside = |path: &str| path == scope || path.starts_with(&join(&scope, ""));
            let all = all.iter().filter(|(path, _)| inside(path));
            all.map(|(path, node)| (path.clone(), node.clone()))
                .collect()
        };
        if below(&live) == from {
            assert_eq!(below(&now), to, "nothing else changed, so it is the branch");
            self.count("merged unchanged", &[]);
        }
        // Undoing it at once leaves no trace, not even in the metadata.
        if self.rng.chance(40) {
            let undone = self.fs.branch_undo(id, self.tick).expect("undo");
            assert!(matches!(undone, MergeOutcome::Applied { .. }), "{undone:?}");
            assert_eq!(self.live(), live);
            self.fs.fsck().expect("fsck");
        }
    }

    fn undo(&mut self, id: u64) {
        let live = self.live();
        let [before, after] = self.ends(id);
        let outcome = self.fs.branch_undo(id, self.tick).expect("undo");
        self.check(id, &live, &[after, before], &outcome, "undone");
    }

    /// Checks the result of a merge or an undo, and tells whether it went through.
    fn check(
        &mut self,
        id: u64,
        live: &Tree,
        [from, to]: &[Tree; 2],
        outcome: &MergeOutcome,
        what: &str,
    ) -> bool {
        let sides = Sides {
            from: View::of(from),
            to: View::of(to),
            onto: View::of(live),
        };
        self.fs.fsck().expect("fsck");
        match outcome {
            MergeOutcome::Applied { settled, .. } => {
                assert_eq!(settled, &[]);
                self.count(what, &[]);
                sides.check_merged(&View::of(&self.live()));
                true
            }
            MergeOutcome::Conflicts(found) => {
                self.count(&format!("not {what}"), found);
                assert_eq!(self.live(), *live);
                let ends = self.ends(id);
                assert!(ends.iter().all(|end| end == from || end == to));
                sides.check_conflicts(found);
                false
            }
            MergeOutcome::HeadMoved { .. } => panic!("nobody else changed the branch"),
        }
    }

    fn refresh(&mut self, id: u64) {
        let live = self.live();
        let ends = self.ends(id);
        let outcome = self.fs.branch_refresh(id, self.tick).expect("refresh");
        self.fs.fsck().expect("fsck");
        assert_eq!(self.live(), live);
        let sides = Sides {
            from: View::of(&ends[0]),
            to: View::of(&ends[1]),
            onto: View::of(&live),
        };
        match outcome {
            MergeOutcome::Applied { settled, .. } => {
                self.count("refreshed", &settled);
                let [base, head] = self.ends(id);
                let scope = self.fs.branch_info(id).expect("info").scope;
                assert_eq!(base, tree(&self.fs, TreeRef::Live, &scope));
                sides.check_refreshed(&View::of(&head), &settled);
                self.check_would_merge_into(id, &scope, &head);
            }
            MergeOutcome::Conflicts(found) => {
                self.count("not refreshed", &found);
                assert_eq!(self.ends(id), ends);
                sides.check_conflicts(&found);
            }
            MergeOutcome::HeadMoved { .. } => unreachable!("a refresh takes no version"),
        }
    }

    /// What has just been refreshed merges without conflicts into what the branch shows.
    fn check_would_merge_into(&self, id: u64, scope: &str, head: &Tree) {
        let mut copy = Fs::mount(self.fs.device().clone()).expect("mount");
        let reviewed = copy.branch_info(id).expect("info").generation;
        let outcome = copy.branch_merge(id, reviewed, self.tick).expect("merge");
        assert!(
            matches!(outcome, MergeOutcome::Applied { .. }),
            "{outcome:?}"
        );
        assert_eq!(tree(&copy, TreeRef::Live, scope), *head);
        copy.fsck().expect("fsck");
    }
}

#[test]
fn random_work_on_both_sides_is_combined_or_stops_without_losing_anything() {
    let tally = campaign(60, |seed, tally| {
        let mut world = World {
            fs: start(),
            rng: Rng::new(seed),
            tick: 1,
            tally,
        };
        for step in 0..160 {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| world.step()));
            if let Err(cause) = result {
                eprintln!("seed {seed}, step {step}");
                std::panic::resume_unwind(cause);
            }
        }
        // Nothing is left behind once every branch is gone.
        for id in world.fs.branch_ids() {
            world.fs.branch_drop(id).expect("drop");
        }
        world.fs.fsck().expect("fsck");
    });
    let Some(tally) = tally else {
        return;
    };
    for what in [
        "merged",
        "merged unchanged",
        "undone",
        "refreshed",
        "not merged: BothChanged",
        "not merged: NameTaken",
        "not merged: FolderNotEmpty",
        "not undone: BothChanged",
        "refreshed: BothChanged",
        "refreshed: NameTaken",
        "refreshed: FolderNotEmpty",
        "not refreshed: FolderMissing",
        "not refreshed: NameTaken",
    ] {
        assert!(
            tally.contains_key(what),
            "{what} never happened: {tally:#?}"
        );
    }
}
