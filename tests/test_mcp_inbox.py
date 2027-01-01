"""Disposable, offline review requests and responses."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pvem_mcp as m


class Inbox(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = m.database(self.root)
        self.addCleanup(self.db.close)
        self.agent = {"name":"alice", "tools":["request_maintenance", "request_sandbox","review_receipts"]}

    def queue(self, sandbox=False):
        if sandbox:
            name, args = "request_sandbox", {"task":"capacity"}
        else:
            name, args = "request_maintenance", {"action":m.MAINTENANCE[0]}
        ticket = m.invoke(self.root, self.db, self.agent, name, args)
        row, = m.review_list(self.db)
        self.assertEqual(row["ticket"],ticket["ticket"])
        return dict(source=m.APP,ticket=row["ticket"],digest=row["digest"],decision="reviewed")

    def receipts(self, name, enabled=True):
        return m.invoke(self.root,self.db,dict(name=name,tools=["review_receipts"] if enabled else []),
                        "review_receipts",{})["receipts"]

    def test_ack_is_scoped_not_authorization(self):
        packet = self.queue()
        self.assertEqual(m.respond(self.db,packet),dict(packet,executed=False))
        with self.assertRaises(ValueError):
            m.respond(self.db,packet)
        self.assertEqual(self.receipts("alice"),[dict(ticket=packet["ticket"],decision="reviewed",executed=False)])
        self.assertEqual(self.receipts("other"),[])
        with self.assertRaises(ValueError):
            self.receipts("alice",False)

    def test_rejects_wrong_binding_or_extra_fields(self):
        packet = self.queue(True)
        for bad in [dict(source="other"),dict(ticket="0"*32),dict(digest="a"*64),dict(decision="run"),
                    dict(destination="callback"),dict(approve=True)]:
            with self.assertRaises(ValueError):
                m.respond(self.db,dict(packet,**bad))
        self.assertEqual(len(m.review_list(self.db)),1)
        self.assertFalse(m.respond(self.db,dict(packet,decision="dismissed"))["executed"])

    def test_stale_and_changed(self):
        packet = self.queue()
        self.db.execute("UPDATE inbox SET choice=?", (m.MAINTENANCE[1],))
        with self.assertRaises(ValueError):
            m.respond(self.db,packet)
        with patch.object(m.time,"time",return_value=m.time.time()+901):
            self.assertFalse(m.review_list(self.db))
            with self.assertRaises(ValueError):
                m.respond(self.db,packet)
        self.assertFalse(self.receipts("alice"))

    def test_audit_failure_rolls_back(self):
        packet = self.queue()
        with patch.object(m,"audit",side_effect=ValueError), self.assertRaises(ValueError):
            m.respond(self.db,packet)
        self.assertEqual(len(m.review_list(self.db)),1)
