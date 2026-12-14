"""Bounded probe state, private configuration and alert transitions."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from platform_core.native_health_monitor import (
    SERVICES, WORKLOADS, MonitorError, Sample, load_config, run_cycle)


class NativeMonitorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        ca=self.file("ca")
        self.obj={"version":1,"state":self.file("state",""),"failure_threshold":2,"services":{}}
        for index,name in enumerate(SERVICES):
            row={"port":8800+index,"ca":ca}
            if name in WORKLOADS:
                row.update(certificate=self.file(name+".pem"),key=self.file(name+".key"))
            self.obj["services"][name]=row

    def file(self,name,body="fixture"):
        p=self.root/name
        p.write_text(body)
        p.chmod(0o600)
        return str(p)

    def config(self):
        return load_config(self.file("monitor.json",json.dumps(self.obj)))

    def test_exact_inventory_and_private_files(self):
        self.assertEqual(len(self.config().targets),9)
        self.obj["failure_threshold"]=True
        with self.assertRaises(MonitorError): self.config()
        self.obj["failure_threshold"]=2
        missing=self.obj["services"].pop("outbox")
        with self.assertRaises(MonitorError): self.config()
        self.obj["services"]["outbox"]=missing
        missing["port"]=self.obj["services"]["content"]["port"]
        with self.assertRaises(MonitorError): self.config()
        missing["port"]=8899
        missing["origin"]="https://external.example"
        with self.assertRaises(MonitorError): self.config()
        del missing["origin"]
        Path(missing["key"]).chmod(0o644)
        with self.assertRaises(MonitorError): self.config()

    async def test_durable_metrics_and_threshold(self):
        config=self.config()
        bad=True
        async def fake(target):
            return Sample("denied" if bad and target.name=="outbox" else "ready",12)
        with patch("platform_core.native_health_monitor.probe",side_effect=fake):
            one=await run_cycle(config)
            self.assertFalse(one["all_ready"])
            self.assertEqual(one["transitions"],[])
            two=await run_cycle(self.config())
            self.assertEqual(two["transitions"],[{"service":"outbox","transition":"failure"}])
            self.assertTrue(two["services"]["outbox"]["alert_active"])
            three=await run_cycle(config)
            self.assertEqual(three["transitions"],[])
            bad=False
            four=await run_cycle(config)
            self.assertTrue(four["all_ready"])
            self.assertEqual(four["transitions"],[{"service":"outbox","transition":"recovery"}])
            self.assertEqual(four["services"]["outbox"]["samples"],4)
            self.assertEqual(four["services"]["outbox"]["successful_samples"],1)
            self.assertEqual(four["services"]["outbox"]["consecutive_failures"],0)
            self.assertNotIn(str(self.root),json.dumps(four))
            self.obj["failure_threshold"]=3
            with self.assertRaises(MonitorError):
                await run_cycle(self.config())
