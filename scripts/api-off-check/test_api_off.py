"""Checks of scripts/api-off.py's normaliser, allow list and comparison on
hand-written rustdoc JSON, and of the repository's own allow list."""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "api-off.py")
SPEC = importlib.util.spec_from_file_location("api_off", SCRIPT)
api_off = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api_off)


def crate(first_id, fn_output="u8", extra=()):
    """A crate `demo` holding a struct `Slot` with one field and an inherent
    impl with one method returning `fn_output`, and a function `seed`, its
    ids counted from `first_id`; `extra` adds `(name, inner)` functions."""
    root, slot, field, imp, method, seed = range(first_id, first_id + 6)
    prim = lambda name: {"primitive": name}
    index = {
        str(root): {"id": root, "crate_id": 0, "name": "demo", "visibility": "public",
                    "docs": "the crate", "span": {"filename": "src/lib.rs"},
                    "inner": {"module": {"items": [slot, seed], "is_crate": True}}},
        str(slot): {"id": slot, "crate_id": 0, "name": "Slot", "visibility": "public",
                    "docs": None,
                    "inner": {"struct": {"kind": {"plain": {"fields": [field],
                                                            "has_stripped_fields": False}},
                                         "generics": {"params": []}, "impls": [imp]}}},
        str(field): {"id": field, "crate_id": 0, "name": "key", "visibility": "public",
                     "inner": {"struct_field": prim("u8")}},
        str(imp): {"id": imp, "crate_id": 0, "name": None, "visibility": "default",
                   "inner": {"impl": {"trait": None, "is_synthetic": False,
                                      "for": {"resolved_path": {"path": "Slot", "id": slot}},
                                      "items": [method]}}},
        str(method): {"id": method, "crate_id": 0, "name": "first", "visibility": "public",
                      "inner": {"function": {"sig": {"inputs": [], "output": prim(fn_output)}}}},
        str(seed): {"id": seed, "crate_id": 0, "name": "seed", "visibility": "public",
                    "docs": "seeds", "inner": {"function": {"sig": {"inputs": [],
                                                                    "output": None}}}},
        "9999": {"id": 9999, "crate_id": 1, "name": "Vec", "visibility": "public",
                 "inner": {"struct": {"kind": {"unit": None}, "impls": []}}},
    }
    paths = {
        str(root): {"crate_id": 0, "path": ["demo"], "kind": "module"},
        str(slot): {"crate_id": 0, "path": ["demo", "Slot"], "kind": "struct"},
        str(seed): {"crate_id": 0, "path": ["demo", "seed"], "kind": "function"},
        "9999": {"crate_id": 1, "path": ["alloc", "vec", "Vec"], "kind": "struct"},
    }
    for offset, (name, inner) in enumerate(extra):
        item_id = first_id + 100 + offset
        index[str(item_id)] = {"id": item_id, "crate_id": 0, "name": name,
                               "visibility": "public", "inner": inner}
        paths[str(item_id)] = {"crate_id": 0, "path": ["demo", name], "kind": "function"}
    return {"root": root, "index": index, "paths": paths}


class Items(unittest.TestCase):
    def test_two_builds_of_one_api_give_the_same_lines_whatever_their_ids(self):
        self.assertEqual(api_off.items(crate(1)), api_off.items(crate(500)))

    def test_each_item_is_named_by_its_path_or_its_parent(self):
        paths = [api_off.item_path(line) for line in api_off.items(crate(1))]
        self.assertIn("demo::Slot", paths)
        self.assertIn("demo::seed", paths)
        self.assertIn("demo::Slot::key", paths)
        self.assertIn('impl[inherent]for[{"resolved_path":{"path":"demo::Slot"}}]::first', paths)
        self.assertNotIn("alloc::vec::Vec", paths, "another crate's item is not listed")

    def test_an_item_moved_into_a_private_module_and_re_exported_is_no_difference(self):
        moved = crate(1)
        hidden, reexport = "700", "701"
        moved["index"][hidden] = {"id": 700, "crate_id": 0, "name": "inner", "visibility": "public",
                                  "inner": {"module": {"items": [6], "is_crate": False}}}
        moved["index"][reexport] = {"id": 701, "crate_id": 0, "name": None, "visibility": "public",
                                    "inner": {"use": {"source": "inner::seed", "name": "seed",
                                                      "id": 6, "is_glob": False}}}
        moved["index"]["1"]["inner"]["module"]["items"] = [2, 701]
        moved["paths"]["6"] = {"crate_id": 0, "path": ["demo", "inner", "seed"], "kind": "function"}
        self.assertEqual(api_off.items(crate(1)), api_off.items(moved))

    def test_a_re_export_under_another_name_is_a_difference(self):
        renamed = crate(1)
        renamed["index"]["701"] = {"id": 701, "crate_id": 0, "name": None, "visibility": "public",
                                   "inner": {"use": {"source": "seed", "name": "plant",
                                                     "id": 6, "is_glob": False}}}
        renamed["index"]["1"]["inner"]["module"]["items"] = [2, 701]
        changed = set(api_off.items(crate(1))) ^ set(api_off.items(renamed))
        self.assertEqual({api_off.item_path(line) for line in changed}, {"demo::seed", "demo::plant"})

    def test_a_type_spelled_otherwise_in_the_source_is_no_difference(self):
        spelled = crate(1)
        spelled["index"]["4"]["inner"]["impl"]["for"] = {"resolved_path": {"path": "crate::Slot",
                                                                           "id": 2}}
        self.assertEqual(api_off.items(crate(1)), api_off.items(spelled))

    def test_a_changed_signature_changes_its_line_alone(self):
        base, head = api_off.items(crate(1)), api_off.items(crate(1, fn_output="u16"))
        changed = sorted(set(base) ^ set(head))
        self.assertEqual(len(changed), 2)
        self.assertTrue(all(api_off.item_path(line).endswith("::first") for line in changed))

    def test_a_doc_change_is_no_difference(self):
        edited = crate(1)
        edited["index"]["6"]["docs"] = "seeds otherwise"
        self.assertEqual(api_off.items(crate(1)), api_off.items(edited))


class Allow(unittest.TestCase):
    ALLOW = ["demo::service::PREFIX"]

    def test_an_entry_allows_itself_and_what_lies_under_it(self):
        self.assertTrue(api_off.allowed("demo::service::PREFIX", self.ALLOW))
        self.assertTrue(api_off.allowed("demo::service::PREFIX::inner", self.ALLOW))

    def test_an_entry_allows_no_sibling_that_shares_its_start(self):
        self.assertFalse(api_off.allowed("demo::service::PREFIXES", self.ALLOW))
        self.assertFalse(api_off.allowed("demo::service", self.ALLOW))

    def test_an_impl_lies_under_the_type_it_is_for(self):
        allow = ["demo::Slot", "demo::Other::first"]
        slot = '{"resolved_path":{"args":null,"path":"demo::Slot"}}'
        other = '{"resolved_path":{"args":null,"path":"demo::Other"}}'
        trait = '{"args":null,"path":"core::clone::Clone"}'
        self.assertTrue(api_off.allowed(f"impl[{trait}]for[{slot}]", allow))
        self.assertTrue(api_off.allowed(f"impl[{trait}]for[{slot}]::clone", allow))
        self.assertTrue(api_off.allowed(f"impl[inherent]for[{other}]::first", allow))
        self.assertFalse(api_off.allowed(f"impl[inherent]for[{other}]::second", allow))
        self.assertFalse(api_off.allowed(f"impl[{trait}]for[{other}]", allow))

    def test_the_repository_allow_list_names_items_of_the_engine(self):
        entries = api_off.read_allow(api_off.ALLOW)
        self.assertTrue(entries)
        crates = {crate.replace("-", "_") for crate in api_off.CRATES}
        for entry in entries:
            self.assertIn(entry.split("::", 1)[0], crates, entry)


class Compare(unittest.TestCase):
    def test_an_added_item_outside_the_allow_list_is_refused(self):
        base = api_off.items(crate(1))
        function = {"function": {"sig": {"inputs": [], "output": None}}}
        head = api_off.items(crate(1, extra=[("allowed_fn", function), ("anchor", function)]))
        removed, added = api_off.compare(base, head, ["demo::allowed_fn"])
        self.assertEqual(removed, [])
        verdicts = {api_off.item_path(line): ok for line, ok in added}
        self.assertEqual(verdicts, {"demo::allowed_fn": True, "demo::anchor": False})

    def test_a_removed_item_is_reported_on_the_base_side(self):
        function = {"function": {"sig": {"inputs": [], "output": None}}}
        base = api_off.items(crate(1, extra=[("gone", function)]))
        removed, added = api_off.compare(base, api_off.items(crate(1)), [])
        self.assertEqual([(api_off.item_path(line), ok) for line, ok in removed],
                         [("demo::gone", False)])
        self.assertEqual(added, [])


if __name__ == "__main__":
    unittest.main()
