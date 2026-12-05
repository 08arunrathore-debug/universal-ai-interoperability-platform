"""Dedicated loopback TLS 1.3 workload listener with native client-certificate metadata."""
import argparse
import hashlib
import ssl

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from .enterprise_sso import ConfigurationError,build_app,load_settings
from .identity_cli import AdminError,_existing_private_path
from .workload_identity import VerifiedPeer


class VerifiedH11Protocol(H11Protocol):
    """Connection-local adapter; forwarded/client-supplied certificate headers are ignored."""
    def connection_made(self,transport):
        super().connection_made(transport)
        try:
            channel=transport.get_extra_info('ssl_object')
            if channel is None or channel.context.verify_mode!=ssl.CERT_REQUIRED or channel.version()!='TLSv1.3':
                raise ValueError('verified mutual TLS required')
            der=channel.getpeercert(binary_form=True); certificate=channel.getpeercert()
            if not der: raise ValueError('client certificate missing')
            peer=VerifiedPeer(hashlib.sha256(der).hexdigest(),tuple(value for kind,value in certificate.get('subjectAltName',()) if kind=='URI'),
                              ssl.cert_time_to_seconds(certificate['notBefore']),ssl.cert_time_to_seconds(certificate['notAfter']))
        except (ValueError,TypeError,KeyError,AttributeError):
            transport.close(); return
        original=self.app
        async def peer_app(scope,receive,send):
            await original({**scope,'uaip.verified_peer':peer},receive,send)
        self.app=peer_app


def tls_config(app,*,certificate,key,client_ca,port=8766):
    if uvicorn.__version__!='0.55.0':
        raise ValueError('install the tested requirements-workloads.txt protocol version')
    config=uvicorn.Config(app,host='127.0.0.1',port=port,http=VerifiedH11Protocol,proxy_headers=False,
        access_log=False,log_level='warning',ssl_certfile=str(certificate),ssl_keyfile=str(key),
        ssl_ca_certs=str(client_ca),ssl_cert_reqs=ssl.CERT_REQUIRED,ssl_keyfile_password="")
    config.load(); config.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    config.ssl.verify_flags |= ssl.VERIFY_X509_STRICT
    return config


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True); parser.add_argument('--certificate',required=True)
    parser.add_argument('--key',required=True); parser.add_argument('--client-ca',required=True)
    parser.add_argument('--port',type=int,default=8766)
    args=parser.parse_args()
    try:
        if not 1<=args.port<=65535: raise ValueError('invalid port')
        paths=[_existing_private_path(value) for value in (args.certificate,args.key,args.client_ca)]
        app=build_app(load_settings(args.config),require_workloads=True)
        config=tls_config(app,certificate=paths[0],key=paths[1],client_ca=paths[2],port=args.port)
    except (AdminError,ConfigurationError,ValueError,OSError,ssl.SSLError):
        parser.exit(2,'Unable to configure the private mutually authenticated TLS listener\n')
    uvicorn.Server(config).run()


if __name__=='__main__': main()
