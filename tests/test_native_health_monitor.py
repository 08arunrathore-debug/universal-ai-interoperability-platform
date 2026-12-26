"""Bounded probe state, private configuration and alert transitions."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from platform_core.native_health_monitor import (
    SERVICES, LEGACY_SERVICES, ADMIN_SERVICES, WORKLOADS, MonitorError, Sample, load_config, run_cycle)


class NativeMonitorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        ca=self.file("ca")
        self.obj={"version":2,"state":self.file("state",""),"failure_threshold":2,"services":{}}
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
        self.assertEqual(len(self.config().targets),17)
        self.assertEqual(set(ADMIN_SERVICES),set(SERVICES)-set(LEGACY_SERVICES))
        self.assertFalse(set(ADMIN_SERVICES)&WORKLOADS)
        admin=self.obj["services"].pop("identity-admin")
        with self.assertRaises(MonitorError): self.config()
        self.obj["services"]["identity-admin"]=admin
        admin["certificate"]=self.file("unexpected.pem")
        with self.assertRaises(MonitorError): self.config()
        del admin["certificate"]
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
            self.assertEqual(one["inventory_version"],2)
            self.assertEqual(one["monitored_services"],17)
            self.assertTrue(one["complete_inventory"])
            self.assertEqual(set(one["services"]),set(SERVICES))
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

    async def test_new_admin_alerts_and_legacy_binding(self):
        all_rows=dict(self.obj["services"])
        self.obj["version"]=1
        self.obj["services"]={k:v for k,v in all_rows.items() if k in LEGACY_SERVICES}
        legacy=self.config()
        self.assertEqual(len(legacy.targets),9)
        async def healthy(target):
            return Sample("ready",1)
        with patch("platform_core.native_health_monitor.probe",side_effect=healthy):
            result=await run_cycle(legacy)
            self.assertTrue(result["all_ready"])
            self.assertFalse(result["complete_inventory"])
            self.assertEqual(result["inventory_version"],1)
            self.assertEqual(result["monitored_services"],9)
            self.assertEqual(set(result["services"]),set(LEGACY_SERVICES))
            self.obj["version"]=2
            self.obj["services"]=all_rows
            with self.assertRaises(MonitorError):
                await run_cycle(self.config())
        self.obj["state"]=self.file("expanded-state","")
        self.obj["failure_threshold"]=1
        async def failing(target):
            return Sample("not-ready" if target.name in ADMIN_SERVICES else "ready",3)
        with patch("platform_core.native_health_monitor.probe",side_effect=failing):
            result=await run_cycle(self.config())
            self.assertFalse(result["all_ready"])
            self.assertEqual({t["service"] for t in result["transitions"]},set(ADMIN_SERVICES))
            self.assertTrue(all(result["services"][n]["alert_active"] for n in ADMIN_SERVICES))
        with patch("platform_core.native_health_monitor.probe",side_effect=healthy):
            result=await run_cycle(self.config())
            self.assertTrue(result["all_ready"])
            self.assertEqual({t["service"] for t in result["transitions"] if t["transition"]=="recovery"},set(ADMIN_SERVICES))
            self.assertTrue(all(result["services"][n]["samples"]==2 for n in ADMIN_SERVICES))

    async def test_snapshot_export_and_freshness(self):
        from platform_core.native_monitor_snapshot import export_snapshot, MonitorSnapshot
        import subprocess
        import sys
        config=self.config()
        with self.assertRaises(MonitorError):
            export_snapshot(config)
        async def fake(target):
            return Sample("denied" if target.name=="outbox" else "ready",12)
        with patch("platform_core.native_health_monitor.probe",side_effect=fake):
            await run_cycle(config)
            await run_cycle(config)
        before=config.state.read_bytes()
        snapshot=export_snapshot(config)
        self.assertEqual(config.state.read_bytes(),before)
        result=subprocess.run([sys.executable,"-m","platform_core.native_health_monitor","snapshot",
            "--config",str(self.root/"monitor.json")],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(result.stdout),snapshot)
        source=MonitorSnapshot(self.file("snapshot.json",json.dumps(snapshot)))
        report=source.read(now=snapshot["checked_at"])
        self.assertEqual(report["ready_services"],16)
        self.assertEqual(report["active_alerts"],1)
        self.assertEqual(report["services"]["outbox"]["samples"],"2")
        self.assertFalse(report["all_ready"])
        self.assertTrue(report["complete_inventory"])
        stale=source.read(now=snapshot["checked_at"]+181)
        self.assertTrue(stale["stale"])
        self.assertIsNone(stale["all_ready"])
        self.obj["failure_threshold"]=3
        with self.assertRaises(MonitorError):
            export_snapshot(self.config())
        snapshot["services"]["outbox"]["alert_active"]=False
        self.file("snapshot.json",json.dumps(snapshot))
        with self.assertRaises(MonitorError):
            source.read()
        snapshot["services"]["outbox"]["alert_active"]=True
        self.file("snapshot.json",json.dumps(snapshot).replace('"inventory_version": 2','"inventory_version": 2,"inventory_version": 2'))
        with self.assertRaises(MonitorError):
            source.read()

    async def test_legacy_snapshot_is_partial(self):
        from platform_core.native_monitor_snapshot import export_snapshot, MonitorSnapshot
        self.obj["version"]=1
        self.obj["services"]={k:v for k,v in self.obj["services"].items() if k in LEGACY_SERVICES}
        config=self.config()
        async def fake(target):
            return Sample("ready",1)
        with patch("platform_core.native_health_monitor.probe",side_effect=fake):
            await run_cycle(config)
        snapshot=export_snapshot(config)
        source=MonitorSnapshot(self.file("snapshot.json",json.dumps(snapshot)))
        result=source.read()
        self.assertFalse(result["complete_inventory"])
        self.assertEqual(result["monitored_services"],9)
        self.assertTrue(result["all_ready"])
        snapshot["services"].pop("outbox")
        self.file("snapshot.json",json.dumps(snapshot))
        with self.assertRaises(MonitorError):
            source.read()

    def test_invalid_inventory_version(self):
        for version in (True,0,3,"2"):
            self.obj["version"]=version
            with self.assertRaises(MonitorError):
                self.config()

