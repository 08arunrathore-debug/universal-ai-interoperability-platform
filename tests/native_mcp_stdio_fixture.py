"""CI-only stdio launcher for the disposable restricted native role fixture."""
import json
import os

import psycopg

from platform_core.context_store import Principal
from platform_core.postgres_mcp_server import create_native_server
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget


def main():
    config=json.loads(os.environ.pop("UAI_NATIVE_MCP_TEST_CONFIG"))
    databases=[]
    for name in ("context","document","knowledge","promotion"):
        role=config["roles"][name]
        if role["database"]!="uai_ci_test" or role["role"]!="uai_ci_"+name:
            raise ValueError("disposable CI targets only")
        databases.append(PostgresDatabase(PostgresTarget(role["database"],role["role"]),
            lambda dsn=role["dsn"]:psycopg.connect(dsn,autocommit=True)))
    server=create_native_server(*databases,principal=Principal(config["tenant"],config["user"]),
                                project=config["project"],subject_type=config["subject_type"])
    server.run(transport="stdio")


if __name__=="__main__":
    main()
