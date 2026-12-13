"""Exercise actual mutually authenticated HTTPS on a disposable loopback socket."""
from datetime import datetime, timedelta, timezone
import http.client
import ipaddress
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from platform_core.postgres_recovery_acceptance import AcceptancePolicy
from platform_core.postgres_recovery_readiness import RecoveryObjectives
from platform_core.recovery import RecoveryError
from platform_core.recovery_witness_service import load_config, prepare
from platform_core.recovery_acceptance_ledger import initialize_ledger
from platform_core.recovery_checkpoint_witness import initialize_witness
from platform_core.recovery_ledger_checkpoints import (
    SignedCheckpoint, capture_baseline, capture_successor,
)
from platform_core.recovery_witness_transport import (
    RemoteWitness, WitnessHTTPServer, client_context, server_context,
)


def _name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])


def _certificate(label,key,issuer,issuer_key,now,*,server=False,ca=False):
    builder=(x509.CertificateBuilder().subject_name(_name(label))
        .issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1))
        .not_valid_after(now+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),critical=False))
    if ca:
        builder=builder.add_extension(x509.KeyUsage(
            digital_signature=True,content_commitment=False,key_encipherment=False,
            data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
            encipher_only=False,decipher_only=False),critical=True)
    else:
        builder=builder.add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
        if server:
            builder=builder.add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
    return builder.sign(issuer_key,hashes.SHA256())


class RemoteWitnessTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.now=datetime.now(timezone.utc)
        ca_key=ec.generate_private_key(ec.SECP256R1())
        ca=_certificate("fixture-ca",ca_key,_name("fixture-ca"),ca_key,self.now,ca=True)
        self.ca=self.root/"ca.pem"
        self.ca.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        identities={}
        for label in ("server","publisher","reader","unlisted"):
            key=ec.generate_private_key(ec.SECP256R1())
            cert=_certificate(label,key,ca.subject,ca_key,self.now,server=label=="server")
            cert_path=self.root/(label+".pem")
            key_path=self.root/(label+".key")
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.touch(mode=0o600)
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            identities[label]=(cert_path,key_path,cert.fingerprint(hashes.SHA256()).hex())
        self.identities=identities
        self.ledger=initialize_ledger(self.root/"ledger.sqlite")
        self.signer=ed25519.Ed25519PrivateKey.generate()
        self.public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.ledger_id="a"*64
        self.baseline=self.sign(capture_baseline(self.ledger,ledger_id=self.ledger_id,
                                                now=self.now,consent=True))
        self.minimum=self.baseline.fingerprint()
        self.witness=initialize_witness(self.root/"witness.sqlite",self.baseline,
            ledger_id=self.ledger_id,public_key=self.public,
            expected_baseline_digest=self.minimum,consent=True)
        cert,key,_=identities["server"]
        context=server_context(certificate=cert,key=key,client_ca=self.ca)
        self.server=WitnessHTTPServer(("127.0.0.1",0),witness=self.witness,context=context,
            reader_pins=(identities["reader"][2],),publisher_pins=(identities["publisher"][2],))
        self.addCleanup(self.server.server_close)
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.01})
        self.thread.start()
        self.addCleanup(self.stop_server)

    def stop_server(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())

    def sign(self,checkpoint):
        return SignedCheckpoint(checkpoint,self.signer.sign(checkpoint.payload()))

    def context(self,role):
        cert,key,_=self.identities[role]
        return client_context(certificate=cert,key=key,server_ca=self.ca)

    def client(self,role="publisher",*,context=None,pin=None):
        return RemoteWitness("127.0.0.1",self.server.server_port,
            context=context if context is not None else self.context(role),
            server_pin=self.identities["server"][2] if pin is None else pin,
            ledger_id=self.ledger_id,public_key=self.public)

    def proposal(self,client):
        def public():
            return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
                serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        template=AcceptancePolicy(challenge="b"*64,source_database="source",target_database="target",
            archive_digest="c"*64,manifest_digest="d"*64,objectives=RecoveryObjectives(120,60),
            operator="operator",reviewer="reviewer",operator_key=public(),reviewer_key=public(),
            valid_from=self.now,valid_until=self.now+timedelta(hours=1))
        guarded=client.open_guarded(self.ledger,minimum_digest=self.minimum)
        guarded.issue(template,now=self.now+timedelta(seconds=1),consent=True)
        return self.sign(capture_successor(self.ledger,self.baseline,ledger_id=self.ledger_id,
            public_key=self.public,expected_previous_digest=self.minimum,
            now=self.now+timedelta(seconds=2)))

    def test_real_tls_publish_status_and_idempotent_readback(self):
        client=self.client()
        self.assertEqual(client.latest(minimum_digest=self.minimum),self.baseline)
        proposal=self.proposal(client)
        self.assertEqual(client.publication_status(proposal,minimum_digest=self.minimum)["state"],
                         "not_published")
        result=client.publish_verified(self.ledger,proposal,minimum_digest=self.minimum,consent=True)
        self.assertTrue(result["witness_published"])
        self.assertFalse(result["activation_allowed"])
        self.assertEqual(client.latest(minimum_digest=proposal.fingerprint()),proposal)
        self.assertEqual(client.publish(proposal,minimum_digest=proposal.fingerprint(),consent=True),proposal)
        self.assertEqual(client.publication_status(proposal,minimum_digest=proposal.fingerprint())["state"],
                         "published_current")

    def test_reader_can_inspect_but_not_publish(self):
        reader=self.client("reader")
        self.assertEqual(reader.latest(minimum_digest=self.minimum),self.baseline)
        proposal=self.proposal(self.client())
        self.assertEqual(reader.publication_status(proposal,minimum_digest=self.minimum)["state"],
                         "not_published")
        with self.assertRaises(RecoveryError):
            reader.publish(proposal,minimum_digest=self.minimum,consent=True)
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_unlisted_peer_missing_client_cert_and_wrong_server_pin(self):
        no_cert=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        no_cert.minimum_version=ssl.TLSVersion.TLSv1_2
        no_cert.load_verify_locations(cafile=self.ca)
        for client in (self.client("unlisted"),self.client(context=no_cert),self.client(pin="f"*64)):
            with self.subTest(client=client.server_pin),self.assertRaises(RecoveryError):
                client.latest(minimum_digest=self.minimum)
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_unknown_ca_and_insecure_context_rejected(self):
        wrong=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        wrong.minimum_version=ssl.TLSVersion.TLSv1_2
        cert,key,_=self.identities["publisher"]
        wrong.load_cert_chain(cert,key)
        with self.assertRaises(RecoveryError):
            self.client(context=wrong).latest(minimum_digest=self.minimum)
        wrong.check_hostname=False
        wrong.verify_mode=ssl.CERT_NONE
        with self.assertRaises(ValueError):
            self.client(context=wrong)

    def test_minimum_pin_required_for_read_publish_and_status(self):
        client=self.client()
        proposal=self.proposal(client)
        for action in (
            lambda:client.latest(minimum_digest="f"*64),
            lambda:client.publish(proposal,minimum_digest="f"*64,consent=True),
            lambda:client.publication_status(proposal,minimum_digest="f"*64),
        ):
            with self.assertRaises(RecoveryError):
                action()
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_malformed_route_encoding_length_and_missing_pin(self):
        for route,headers in (
            ("/unknown",{}),
            ("/v1/latest",{"Content-Length":"1"}),
            ("/v1/latest",{"Transfer-Encoding":"chunked"}),
            ("/v1/latest",{"X-Recovery-Minimum":"bad"}),
            ("/v1/publish",{"Content-Length":str(8*1024*1024)}),
        ):
            conn=http.client.HTTPSConnection("127.0.0.1",self.server.server_port,
                                           timeout=5,context=self.context("publisher"))
            try:
                conn.request("POST",route,body=b"",headers={
                    "Content-Type":"application/octet-stream",
                    "X-Recovery-Minimum":self.minimum,**headers})
                response=conn.getresponse()
                self.assertIn(response.status,(400,404))
                self.assertEqual(response.read(),b"")
            finally:
                conn.close()
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_lost_publication_acknowledgement_is_inspectable(self):
        client=self.client()
        proposal=self.proposal(client)
        original=self.witness.publish

        def committed_then_failed(*args,**kwargs):
            original(*args,**kwargs)
            raise RecoveryError("fixture private acknowledgement error")

        with patch.object(self.witness,"publish",side_effect=committed_then_failed) as call:
            with self.assertRaises(RecoveryError) as error:
                client.publish(proposal,minimum_digest=self.minimum,consent=True)
            self.assertNotIn("fixture private",str(error.exception))
            call.assert_called_once()
        self.assertEqual(client.publication_status(proposal,minimum_digest=self.minimum)["state"],
                         "published_current")
        self.assertEqual(client.latest(minimum_digest=proposal.fingerprint()),proposal)


    def service_config(self):
        cert,key,_=self.identities["server"]
        for path in (cert,key,self.ca):
            path.chmod(0o600)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1",0))
            port=probe.getsockname()[1]
        self.config_path=self.root/"service.json"
        self.config_path.touch(mode=0o600)
        return {
            "version":1,"bind":"127.0.0.1","port":port,
            "witness_path":str(self.witness.path),"ledger_id":self.ledger_id,
            "checkpoint_public_key":self.public.hex(),"baseline_digest":self.minimum,
            "minimum_digest":self.minimum,"certificate":str(cert),"key":str(key),
            "client_ca":str(self.ca),"reader_pins":[self.identities["reader"][2]],
            "publisher_pins":[self.identities["publisher"][2]],
        }

    def write_config(self,config):
        self.config_path.write_text(json.dumps(config),encoding="utf-8")
        return load_config(self.config_path)

    def test_service_startup_check_is_read_only(self):
        config=self.write_config(self.service_config())
        before=self.witness.path.read_bytes()
        witness,context=prepare(config)
        self.assertEqual(witness.latest(),self.baseline)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        self.assertEqual(self.witness.path.read_bytes(),before)
        result=subprocess.run([sys.executable,"-m","platform_core.recovery_witness_service",
                               "check","--config",str(self.config_path)],
                              capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),"witness configuration verified")
        self.assertEqual(self.witness.path.read_bytes(),before)

    def test_service_config_rejects_unsafe_bind_schema_and_permissions(self):
        config=self.service_config()
        for changes in (
            {"bind":"0.0.0.0"},{"bind":"8.8.8.8"},{"bind":"localhost"},
            {"port":0},{"port":443},{"port":True},{"version":True},
            {"extra":"unknown"},{"checkpoint_public_key":"bad"},
            {"key":"relative.key"},{"reader_pins":config["publisher_pins"]},
            {"reader_pins":[config["reader_pins"][0]]*2},
            {"reader_pins":[],"publisher_pins":[]},
        ):
            with self.subTest(changes=changes),self.assertRaises(RecoveryError):
                self.write_config({**config,**changes})
        self.config_path.write_text('{"version":1,"version":1}',encoding="utf-8")
        with self.assertRaises(RecoveryError):
            load_config(self.config_path)
        self.write_config(config)
        self.config_path.chmod(0o644)
        with self.assertRaises(RecoveryError):
            load_config(self.config_path)
        self.config_path.chmod(0o600)
        key=Path(config["key"])
        key.chmod(0o644)
        with self.assertRaises(RecoveryError):
            load_config(self.config_path)

    def test_service_startup_rejects_stale_pin_or_mismatched_tls_key(self):
        config=self.service_config()
        with self.assertRaisesRegex(RecoveryError,"rolled back or diverged"):
            prepare(self.write_config({**config,"minimum_digest":"f"*64}))
        with self.assertRaisesRegex(RecoveryError,"TLS configuration failed"):
            prepare(self.write_config({**config,"key":str(self.identities["reader"][1])}))
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_service_cli_refuses_invalid_config_without_secret_details(self):
        config=self.service_config()
        self.write_config(config)
        self.config_path.write_text('{"private fixture":"secret-value"}',encoding="utf-8")
        result=subprocess.run([sys.executable,"-m","platform_core.recovery_witness_service",
                               "check","--config",str(self.config_path)],
                              capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,1)
        self.assertNotIn("secret-value",result.stderr)
        self.assertNotIn(str(self.config_path),result.stderr)
        self.assertEqual(result.stdout,"")

    def test_service_process_start_publish_sigterm_and_restart(self):
        config=self.service_config()
        self.write_config(config)

        def start():
            process=subprocess.Popen([sys.executable,"-m","platform_core.recovery_witness_service",
                                      "serve","--config",str(self.config_path)],
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            self.addCleanup(cleanup,process)
            ready,_,_=select.select([process.stdout],[],[],15)
            self.assertTrue(ready,"service readiness deadline exceeded")
            self.assertEqual(process.stdout.readline().strip(),"witness service ready")
            return process

        def cleanup(process):
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)

        process=start()
        client=RemoteWitness("127.0.0.1",config["port"],context=self.context("publisher"),
            server_pin=self.identities["server"][2],ledger_id=self.ledger_id,public_key=self.public)
        proposal=self.proposal(client)
        self.assertTrue(client.publish_verified(self.ledger,proposal,
            minimum_digest=self.minimum,consent=True)["witness_published"])
        process.terminate()
        self.assertEqual(process.wait(timeout=15),0)
        # Restart against the externally retained newer checkpoint.
        self.write_config({**config,"minimum_digest":proposal.fingerprint()})
        restarted=start()
        self.assertEqual(client.latest(minimum_digest=proposal.fingerprint()),proposal)
        restarted.terminate()
        self.assertEqual(restarted.wait(timeout=15),0)


    def test_service_refuses_occupied_bind_address(self):
        config=self.service_config()
        self.write_config({**config,"port":self.server.server_port})
        result=subprocess.run([sys.executable,"-m","platform_core.recovery_witness_service",
                               "serve","--config",str(self.config_path)],
                              capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,1)
        self.assertNotIn("witness service ready",result.stdout)
        self.assertEqual(self.client().latest(minimum_digest=self.minimum),self.baseline)


    def test_service_refuses_expired_certificate_before_loading_tls(self):
        config=self.service_config()
        key=ec.generate_private_key(ec.SECP256R1())
        cert=_certificate("expired",key,_name("expired"),key,
                          self.now-timedelta(days=3),server=True)
        path=self.root/"expired.pem"
        path.touch(mode=0o600)
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        validated=self.write_config({**config,"certificate":str(path)})
        with patch("platform_core.recovery_witness_service.server_context") as context:
            with self.assertRaisesRegex(RecoveryError,"TLS configuration failed"):
                prepare(validated)
            context.assert_not_called()
