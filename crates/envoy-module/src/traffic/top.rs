//! Space-Saving (Metwally et al. 2005): the `k` most frequent keys in `k`
//! entries. A key that is not tracked takes the place of the smallest entry
//! and inherits its count, so counts may be high, never low, by at most that
//! entry's `error`; lower entries may be missing. The keys are the
//! requester's to choose, which is why the table is bounded at all.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) key: String,
    pub(crate) count: u64,
    /// What the count may be over by.
    pub(crate) error: u64,
    /// Of `count`, the ones refused (requested pages only).
    pub(crate) blocked: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Top {
    capacity: usize,
    entries: Vec<Entry>,
    /// Everything counted, kept or not: what the entries leave out is
    /// `total` less their sum.
    total: u64,
}

impl Top {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            total: 0,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub(crate) fn add(&mut self, key: &str, blocked: bool) {
        self.add_counted(key, 1, u64::from(blocked));
    }

    fn add_counted(&mut self, key: &str, count: u64, blocked: u64) {
        self.total = self.total.saturating_add(count);
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) {
            entry.count = entry.count.saturating_add(count);
            entry.blocked = entry.blocked.saturating_add(blocked);
            return;
        }
        if self.entries.len() < self.capacity {
            self.entries.push(Entry {
                key: key.to_string(),
                count,
                error: 0,
                blocked,
            });
            return;
        }
        let Some(smallest) = self.entries.iter_mut().min_by_key(|entry| entry.count) else {
            return;
        };
        let inherited = smallest.count;
        smallest.key.clear();
        smallest.key.push_str(key);
        smallest.count = inherited.saturating_add(count);
        smallest.error = inherited;
        smallest.blocked = blocked;
    }

    /// Both tables' counts by key, the first `capacity` kept: approximate,
    /// as the design says of every top.
    pub(crate) fn merge(&mut self, other: &Self) {
        let mut all = std::mem::take(&mut self.entries);
        for theirs in &other.entries {
            match all.iter_mut().find(|entry| entry.key == theirs.key) {
                Some(entry) => {
                    entry.count = entry.count.saturating_add(theirs.count);
                    entry.error = entry.error.saturating_add(theirs.error);
                    entry.blocked = entry.blocked.saturating_add(theirs.blocked);
                }
                None => all.push(theirs.clone()),
            }
        }
        all.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        all.truncate(self.capacity);
        self.entries = all;
        self.total = self.total.saturating_add(other.total);
    }

    /// The entries, largest first, ties by key so that output is stable.
    pub(crate) fn sorted(&self) -> Vec<&Entry> {
        let mut entries: Vec<&Entry> = self.entries.iter().collect();
        entries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        entries
    }

    /// What the entries do not account for.
    pub(crate) fn other(&self) -> u64 {
        let kept: u64 = self.entries.iter().map(|entry| entry.count).sum();
        self.total.saturating_sub(kept)
    }

    #[cfg(test)]
    pub(crate) fn total(&self) -> u64 {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_frequent_keys_within_its_bound() {
        // Space-Saving keeps every key seen more than total / k times:
        // 2500 / 8, under both of the frequent ones.
        let mut top = Top::new(8);
        for round in 0..1000 {
            top.add("/home", false);
            if round % 2 == 0 {
                top.add("/products", round % 4 == 0);
            }
            // A crowd of keys seen once each.
            top.add(&format!("/noise/{round}"), false);
        }
        let sorted = top.sorted();
        assert_eq!(sorted.len(), 8);
        assert_eq!(sorted[0].key, "/home");
        assert!(sorted[0].count >= 1000 && sorted[0].count - sorted[0].error <= 1000);
        assert_eq!(sorted[1].key, "/products");
        assert!(sorted[1].count >= 500);
        assert_eq!(top.total(), 2500);
    }

    #[test]
    fn counts_blocks_of_a_kept_key() {
        let mut top = Top::new(2);
        top.add("/a", true);
        top.add("/a", false);
        top.add("/b", true);
        let sorted = top.sorted();
        assert_eq!(
            (sorted[0].key.as_str(), sorted[0].count, sorted[0].blocked),
            ("/a", 2, 1)
        );
        assert_eq!(top.other(), 0);
    }

    #[test]
    fn merging_adds_by_key_and_keeps_the_bound() {
        let mut one = Top::new(2);
        let mut two = Top::new(2);
        for _ in 0..5 {
            one.add("a", false);
            two.add("a", false);
        }
        one.add("b", false);
        two.add("c", false);
        two.add("c", false);
        one.merge(&two);
        let sorted = one.sorted();
        assert_eq!(sorted.len(), 2);
        assert_eq!((sorted[0].key.as_str(), sorted[0].count), ("a", 10));
        assert_eq!((sorted[1].key.as_str(), sorted[1].count), ("c", 2));
        assert_eq!(one.total(), 13);
        assert_eq!(one.other(), 1);
    }
}
