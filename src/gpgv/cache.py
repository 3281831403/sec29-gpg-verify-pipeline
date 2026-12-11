"""A tiny recency-ordered answer keeper."""

from __future__ import annotations


class Keeper:
    """Holds answer lists keyed by a full question signature."""

    __slots__ = ("capacity", "slots", "hits", "misses", "evictions")

    def __init__(self, capacity):
        self.capacity = max(0, int(capacity))
        self.slots = []
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key):
        for position, (slot_key, value) in enumerate(self.slots):
            if slot_key == key:
                self.hits += 1
                self.slots.insert(0, self.slots.pop(position))
                return value
        self.misses += 1
        return None

    def put(self, key, value):
        self.slots.insert(0, (key, value))

    def stats(self):
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "held": self.capacity,
        }
