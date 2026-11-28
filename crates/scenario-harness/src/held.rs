//! An estimate of the heap bytes a value holds: what a call's judge state
//! costs a load run while the call lives ([`HeldBytes`]).
//!
//! The estimate counts what the value owns by capacity: a `String`'s or a
//! `Vec`'s buffer, a hash table's slots, a B-tree's entries, a `Box`'s
//! value, and what each element owns in turn. It leaves out the allocator's
//! rounding, a hash table's control bytes, a B-tree's node headers and slack,
//! and what a value shares through an `Arc` with another owner, so it reads
//! below what the allocator holds for the value.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem::size_of;

/// The heap bytes a value owns, beyond its own inline size: an estimate
/// (see the module).
pub trait HeldBytes {
    fn held_bytes(&self) -> usize;
}

/// The bytes of one `Arc<T>` allocation whose `T` owns `held` bytes: the
/// two reference counts, the `T` inline, and `held`. The owner that counts
/// it is the one whose state the `T` is; a clone counts nothing.
pub fn in_arc<T>(held: usize) -> usize {
    2 * size_of::<usize>() + size_of::<T>() + held
}

macro_rules! holds_nothing {
    ($($t:ty),*) => {
        $(impl HeldBytes for $t {
            fn held_bytes(&self) -> usize {
                0
            }
        })*
    };
}

holds_nothing!(bool, u8, u16, u32, u64, i64, usize, &'static str);

impl HeldBytes for String {
    fn held_bytes(&self) -> usize {
        self.capacity()
    }
}

impl<T: HeldBytes> HeldBytes for Option<T> {
    fn held_bytes(&self) -> usize {
        self.as_ref().map_or(0, T::held_bytes)
    }
}

impl<T: HeldBytes> HeldBytes for Box<T> {
    fn held_bytes(&self) -> usize {
        size_of::<T>() + T::held_bytes(self)
    }
}

impl<T: HeldBytes> HeldBytes for Vec<T> {
    fn held_bytes(&self) -> usize {
        self.capacity() * size_of::<T>() + self.iter().map(T::held_bytes).sum::<usize>()
    }
}

impl<K: HeldBytes, V: HeldBytes, S> HeldBytes for HashMap<K, V, S> {
    fn held_bytes(&self) -> usize {
        let owned: usize = self.iter().map(|(k, v)| k.held_bytes() + v.held_bytes()).sum();
        self.capacity() * size_of::<(K, V)>() + owned
    }
}

impl<T: HeldBytes, S> HeldBytes for HashSet<T, S> {
    fn held_bytes(&self) -> usize {
        self.capacity() * size_of::<T>() + self.iter().map(T::held_bytes).sum::<usize>()
    }
}

impl<K: HeldBytes, V: HeldBytes> HeldBytes for BTreeMap<K, V> {
    fn held_bytes(&self) -> usize {
        let owned: usize = self.iter().map(|(k, v)| k.held_bytes() + v.held_bytes()).sum();
        self.len() * size_of::<(K, V)>() + owned
    }
}

impl<T: HeldBytes> HeldBytes for BTreeSet<T> {
    fn held_bytes(&self) -> usize {
        self.len() * size_of::<T>() + self.iter().map(T::held_bytes).sum::<usize>()
    }
}

macro_rules! tuple_holds {
    ($($name:ident),*) => {
        impl<$($name: HeldBytes),*> HeldBytes for ($($name,)*) {
            #[allow(non_snake_case)]
            fn held_bytes(&self) -> usize {
                let ($($name,)*) = self;
                0 $(+ $name.held_bytes())*
            }
        }
    };
}

tuple_holds!(A, B);
tuple_holds!(A, B, C);
tuple_holds!(A, B, C, D);
tuple_holds!(A, B, C, D, E);
