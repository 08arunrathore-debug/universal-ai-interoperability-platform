"""CI-only stdio launcher for the disposable restricted native role fixture."""
import json
import os

import psycopg

from platform_core.context_store import Principal
from platform_core.postgres_mcp_server import create_native_server
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget


class FixtureEmbedder:
    fingerprint="native-mcp-semantic-fixture-v1"

    def embed(self,texts):
        return [[1.0,0.0] if "shared" in text else [0.0,1.0] for text in texts]


def main():
    config=json.loads(os.environ.pop("UAI_NATIVE_MCP_TEST_CONFIG"))
    databases=[]
    names=("context","document","knowledge","promotion","semantic","ingest")
    if "organization" in config["roles"]:
        names+=("organization",)
    for name in names:
        role=config["roles"][name]
        if role["database"]!="uai_ci_test" or role["role"]!="uai_ci_"+name:
            raise ValueError("disposable CI targets only")
        databases.append(PostgresDatabase(PostgresTarget(role["database"],role["role"]),
            lambda dsn=role["dsn"]:psycopg.connect(dsn,autocommit=True)))
    server=create_native_server(*databases[:4],semantic_database=databases[4],embedder=FixtureEmbedder(),principal=Principal(config["tenant"],config["user"]),
                                project=config["project"],subject_type=config["subject_type"],
                                ingestion_database=databases[5] if config["subject_type"]=="service" else None,
                                organization_database=databases[6] if len(databases)==7 else None)
    server.run(transport="stdio")


if __name__=="__main__":
    main()
