"""A lab run deletes its own bucket and no other: python3 -m unittest discover -s spike -p 'test_lab_bucket.py'."""

import unittest

import lab_bucket


class Store:
    """Buckets of objects; the first `lagging` deletes of an emptied bucket fail, as a store that has
    not caught up does. Every call is noted with its bucket."""

    def __init__(self, buckets, lagging=0):
        self.buckets, self.lagging, self.calls = buckets, lagging, []

    def create_bucket(self, Bucket):
        self.calls.append(("create", Bucket))
        self.buckets[Bucket] = []

    def list_objects_v2(self, Bucket):
        self.calls.append(("list", Bucket))
        return {"Contents": [{"Key": k} for k in self.buckets[Bucket][:1000]]}

    def delete_objects(self, Bucket, Delete):
        self.calls.append(("delete objects", Bucket))
        gone = {o["Key"] for o in Delete["Objects"]}
        self.buckets[Bucket] = [k for k in self.buckets[Bucket] if k not in gone]

    def delete_bucket(self, Bucket):
        self.calls.append(("delete bucket", Bucket))
        assert not self.buckets[Bucket]
        if self.lagging:
            self.lagging -= 1
            raise RuntimeError("BucketNotEmpty")
        del self.buckets[Bucket]


class Test(unittest.TestCase):
    def test_a_run_deletes_its_bucket_and_no_other(self):
        other = "ortam-lab-save-0000aaaa"
        store = Store({other: [f"o{i}" for i in range(2500)]}, lagging=2)
        ours = lab_bucket.make(store, "ortam-lab-save-")
        self.assertTrue(ours.startswith("ortam-lab-save-") and ours != other)
        store.buckets[ours] = [f"p{i}" for i in range(2500)]
        self.assertTrue(lab_bucket.delete(store, ours, wait_secs=0))
        self.assertNotIn(ours, store.buckets)
        self.assertEqual(len(store.buckets[other]), 2500, "another run's objects are untouched")
        self.assertEqual({b for _, b in store.calls}, {ours}, "nothing but its own bucket is even looked at")

    def test_a_bucket_that_stays_is_said_so(self):
        store = Store({"ortam-lab-save-0000bbbb": []}, lagging=5)
        self.assertFalse(lab_bucket.delete(store, "ortam-lab-save-0000bbbb", tries=3, wait_secs=0))
        self.assertIn("ortam-lab-save-0000bbbb", store.buckets)


if __name__ == "__main__":
    unittest.main()
