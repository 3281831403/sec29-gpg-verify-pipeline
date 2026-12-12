"""A tiny recency-ordered, capacity-bounded answer keeper.

Keys are full question signatures.  A stored row list never leaves the
keeper by reference: both :meth:`get` and :meth:`put` copy the row
dictionaries, so a caller that mutates an answer it received cannot
poison a later answer for the same question.
"""

from __future__ import annotations


class Keeper:
    """Holds answer lists keyed by a full question signature."""

    __slots__ = ("capacity", "slots", "hits", "misses", "evictions")

    def __init__(self, capacity):
        self.capacity = max(0, int(capacity))
        # MRU-first list of ``[key, [row, ...]]`` pairs.
        self.slots = []
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    @staticmethod
    def _copy_rows(rows):
        return [dict(row) for row in rows]

    def get(self, key):
        for position, (slot_key, value) in enumerate(self.slots):
            if slot_key == key:
                self.hits += 1
                self.slots.insert(0, self.slots.pop(position))
                return self._copy_rows(value)
        self.misses += 1
        return None

    def put(self, key, rows):
        if self.capacity <= 0:
            return
        for position, (slot_key, _value) in enumerate(self.slots):
            if slot_key == key:
                self.slots[position][1] = self._copy_rows(rows)
                self.slots.insert(0, self.slots.pop(position))
                return
        self.slots.insert(0, [key, self._copy_rows(rows)])
        while len(self.slots) > self.capacity:
            self.slots.pop()
            self.evictions += 1

    def stats(self):
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "held": len(self.slots),
        }
