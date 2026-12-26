// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` collections (`HashMap`, `HashSet`, `DefaultHasher`) and
//! re-exported `alloc::collections` structures with zero `unsafe` code.
#![forbid(unsafe_code)]

pub use alloc::collections::{BTreeMap, BTreeSet, BinaryHeap, LinkedList, VecDeque};

use alloc::vec::Vec;
use core::{
    borrow::Borrow,
    fmt,
    hash::{Hash, Hasher},
    iter::Map,
    mem,
};

const INITIAL_BUCKETS: usize = 8;
const MAX_LOAD_NUM: usize = 7;
const MAX_LOAD_DEN: usize = 10;
const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Deterministic 64-bit FNV-1a [`Hasher`] for `#![no_std]` [`HashMap`] and [`HashSet`].
#[derive(Clone, Debug)]
pub struct DefaultHasher(u64);

impl DefaultHasher {
    pub const fn new() -> Self {
        Self(FNV1A_OFFSET)
    }
}
impl Default for DefaultHasher {
    fn default() -> Self {
        Self::new()
    }
}
impl Hasher for DefaultHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(FNV1A_PRIME);
        }
    }
}

fn hash_key<Q: Hash + ?Sized>(key: &Q) -> u64 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

#[derive(Clone)]
enum Slot<K, V> {
    Empty,
    Tombstone,
    Occupied(u64, K, V),
}

/// Borrowing iterator over `(&K, &V)` entries in a [`HashMap`].
pub struct Iter<'a, K, V>(core::slice::Iter<'a, Slot<K, V>>);
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.find_map(|s| match s {
            Slot::Occupied(_, k, v) => Some((k, v)),
            _ => None,
        })
    }
}

/// Owning iterator over `(K, V)` entries in a [`HashMap`].
pub struct IntoIter<K, V>(alloc::vec::IntoIter<Slot<K, V>>);
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.find_map(|s| match s {
            Slot::Occupied(_, k, v) => Some((k, v)),
            _ => None,
        })
    }
}

pub type Keys<'a, K, V> = Map<Iter<'a, K, V>, fn((&'a K, &'a V)) -> &'a K>;
pub type Values<'a, K, V> = Map<Iter<'a, K, V>, fn((&'a K, &'a V)) -> &'a V>;
pub type SetIntoIter<K> = Map<IntoIter<K, ()>, fn((K, ())) -> K>;

/// Pure `#![no_std]` open-addressed hash map with linear probing and tombstones.
#[derive(Clone)]
pub struct HashMap<K, V> {
    buckets: Vec<Slot<K, V>>,
    len: usize,
    tombstones: usize,
}

impl<K, V> HashMap<K, V> {
    pub const fn new() -> Self {
        Self {
            buckets: Vec::new(),
            len: 0,
            tombstones: 0,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let count = if capacity == 0 {
            0
        } else {
            capacity
                .saturating_mul(MAX_LOAD_DEN)
                .div_ceil(MAX_LOAD_NUM)
                .max(INITIAL_BUCKETS)
                .checked_next_power_of_two()
                .expect("HashMap capacity overflow")
        };
        Self {
            buckets: (0..count).map(|_| Slot::Empty).collect(),
            len: 0,
            tombstones: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn clear(&mut self) {
        self.buckets.fill_with(|| Slot::Empty);
        self.len = 0;
        self.tombstones = 0;
    }
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(self.buckets.iter())
    }
    pub fn keys(&self) -> Keys<'_, K, V> {
        self.iter().map(|(k, _)| k)
    }
    pub fn values(&self) -> Values<'_, K, V> {
        self.iter().map(|(_, v)| v)
    }

    fn find_slot<Q: Eq + ?Sized>(&self, hash: u64, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
    {
        let mask = self.buckets.len().checked_sub(1)?;
        let mut idx = (hash as usize) & mask;
        for _ in 0..self.buckets.len() {
            match &self.buckets[idx] {
                Slot::Empty => return None,
                Slot::Occupied(h, k, _) if *h == hash && k.borrow() == key => return Some(idx),
                _ => idx = (idx + 1) & mask,
            }
        }
        None
    }

    pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let idx = self.find_slot(hash_key(key), key)?;
        match &self.buckets[idx] {
            Slot::Occupied(_, _, v) => Some(v),
            _ => None,
        }
    }

    pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let idx = self.find_slot(hash_key(key), key)?;
        match &mut self.buckets[idx] {
            Slot::Occupied(_, _, v) => Some(v),
            _ => None,
        }
    }

    pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.find_slot(hash_key(key), key).is_some()
    }

    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let idx = self.find_slot(hash_key(key), key)?;
        let Slot::Occupied(_, _, v) = mem::replace(&mut self.buckets[idx], Slot::Tombstone) else {
            return None;
        };
        self.len -= 1;
        self.tombstones += 1;
        Some(v)
    }
}

impl<K: Hash + Eq, V> HashMap<K, V> {
    fn rehash(&mut self, new_buckets: usize) {
        let mask = new_buckets - 1;
        let old = mem::replace(
            &mut self.buckets,
            (0..new_buckets).map(|_| Slot::Empty).collect(),
        );
        self.tombstones = 0;
        for slot in old {
            if let Slot::Occupied(h, k, v) = slot {
                let mut idx = (h as usize) & mask;
                while !matches!(self.buckets[idx], Slot::Empty) {
                    idx = (idx + 1) & mask;
                }
                self.buckets[idx] = Slot::Occupied(h, k, v);
            }
        }
    }

    fn ensure_capacity(&mut self) {
        let cap = self.buckets.len();
        if cap == 0 {
            self.rehash(INITIAL_BUCKETS);
        } else if (self.len + self.tombstones + 1) * MAX_LOAD_DEN > cap * MAX_LOAD_NUM {
            let grow = (self.len + 1) * MAX_LOAD_DEN > cap * MAX_LOAD_NUM;
            self.rehash(if grow { cap * 2 } else { cap });
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.ensure_capacity();
        let hash = hash_key(&key);
        let mask = self.buckets.len() - 1;
        let mut idx = (hash as usize) & mask;
        let mut first_tomb = None;
        loop {
            match &mut self.buckets[idx] {
                Slot::Empty => {
                    let target = first_tomb.unwrap_or(idx);
                    self.tombstones -= usize::from(first_tomb.is_some());
                    self.buckets[target] = Slot::Occupied(hash, key, value);
                    self.len += 1;
                    return None;
                }
                Slot::Tombstone => {
                    first_tomb.get_or_insert(idx);
                }
                Slot::Occupied(h, k, v) if *h == hash && *k == key => {
                    return Some(mem::replace(v, value));
                }
                Slot::Occupied(..) => {}
            }
            idx = (idx + 1) & mask;
        }
    }
}

impl<K, V> Default for HashMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}
impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for HashMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}
impl<K: Hash + Eq, V: PartialEq> PartialEq for HashMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}
impl<K: Hash + Eq, V: Eq> Eq for HashMap<K, V> {}
impl<K: Hash + Eq, V> FromIterator<(K, V)> for HashMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let iter = iter.into_iter();
        let mut map = Self::with_capacity(iter.size_hint().0);
        for (k, v) in iter {
            map.insert(k, v);
        }
        map
    }
}
impl<K, V> IntoIterator for HashMap<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        IntoIter(self.buckets.into_iter())
    }
}
impl<'a, K, V> IntoIterator for &'a HashMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Pure `#![no_std]` hash set layered over [`HashMap`].
#[derive(Clone)]
pub struct HashSet<K> {
    map: HashMap<K, ()>,
}

impl<K> HashSet<K> {
    pub const fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            map: HashMap::with_capacity(capacity),
        }
    }
    pub const fn len(&self) -> usize {
        self.map.len()
    }
    pub const fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn clear(&mut self) {
        self.map.clear();
    }
    pub fn iter(&self) -> Keys<'_, K, ()> {
        self.map.keys()
    }
    pub fn contains<Q: Hash + Eq + ?Sized>(&self, value: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.map.contains_key(value)
    }
    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, value: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.map.remove(value).is_some()
    }
}
impl<K: Hash + Eq> HashSet<K> {
    pub fn insert(&mut self, value: K) -> bool {
        self.map.insert(value, ()).is_none()
    }
}
impl<K> Default for HashSet<K> {
    fn default() -> Self {
        Self::new()
    }
}
impl<K: fmt::Debug> fmt::Debug for HashSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}
impl<K: Hash + Eq> PartialEq for HashSet<K> {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}
impl<K: Hash + Eq> Eq for HashSet<K> {}
impl<K: Hash + Eq> FromIterator<K> for HashSet<K> {
    fn from_iter<T: IntoIterator<Item = K>>(iter: T) -> Self {
        let mut set = Self::new();
        for item in iter {
            set.insert(item);
        }
        set
    }
}
impl<K> IntoIterator for HashSet<K> {
    type Item = K;
    type IntoIter = SetIntoIter<K>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.into_iter().map(|(k, ())| k)
    }
}
impl<'a, K> IntoIterator for &'a HashSet<K> {
    type Item = &'a K;
    type IntoIter = Keys<'a, K, ()>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String};

    #[test]
    fn insert_overwrite_resize_tombstones_hashset_and_iter() {
        let mut map = HashMap::new();
        assert!(map.is_empty());
        assert_eq!(map.insert(String::from("alpha"), 10u64), None);
        assert_eq!(map.insert(String::from("alpha"), 42u64), Some(10));
        *map.get_mut("alpha").unwrap() += 8;
        assert_eq!(map.get("alpha"), Some(&50));
        for i in 0..96u64 {
            assert_eq!(map.insert(format!("k{i}"), i * 3), None);
        }
        assert_eq!(map.len(), 97);
        assert!(map.buckets.len().is_power_of_two());
        assert!(map.len * MAX_LOAD_DEN <= map.buckets.len() * MAX_LOAD_NUM);
        assert!((0..96u64).all(|i| map.get(format!("k{i}").as_str()) == Some(&(i * 3))));

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct Collide(u32);
        impl Hash for Collide {
            fn hash<H: Hasher>(&self, state: &mut H) {
                0xCAFE_u64.hash(state);
            }
        }
        let mut cm = HashMap::with_capacity(4);
        for (k, v) in [(1, 10), (2, 20), (3, 30)] {
            assert_eq!(cm.insert(Collide(k), v), None);
        }
        assert_eq!(cm.remove(&Collide(1)), Some(10));
        assert_eq!((cm.tombstones, cm.get(&Collide(3))), (1, Some(&30)));
        assert_eq!(cm.insert(Collide(3), 33), Some(30));
        assert_eq!(cm.insert(Collide(4), 40), None);
        assert_eq!(cm.tombstones, 0);
        cm.clear();
        assert!(cm.is_empty() && !cm.contains_key(&Collide(2)));

        let a: HashMap<&str, i32> = [("x", 1), ("y", 2), ("z", 3)].into_iter().collect();
        let b: HashMap<&str, i32> = [("z", 3), ("x", 1), ("y", 2)].into_iter().collect();
        assert_eq!(a, b);
        assert!(format!("{a:?}").contains("\"x\""));
        assert_eq!((a.clone().keys().count(), a.values().sum::<i32>()), (3, 6));
        assert_eq!(a.into_iter().count(), 3);

        let mut set: HashSet<u32> = [1, 2, 3, 2].into_iter().collect();
        assert!(set.len() == 3 && !set.insert(2) && set.insert(4) && set.contains(&4));
        assert!(set.remove(&1) && !set.remove(&99) && set == [4, 3, 2].into_iter().collect());
        assert_eq!(set.iter().copied().sum::<u32>(), 9);
        assert_eq!(set.into_iter().sum::<u32>(), 9);
    }
}
