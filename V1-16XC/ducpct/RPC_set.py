#!/usr/bin/env python3

import os
from pathlib import Path

from lxml import etree
from ncclient import manager

from olt_factory_reset_console import OLT_PASSWORD

OLT_HOST = "192.168.100.247"
OLT_PORT = 830
BASE_NAMESPACE = "urn:ietf:params:xml:ns:netconf:base:1.0"
RPC_FILE = Path(__file__).with_name("TPM-706_Single_RPC.xml")


def RPC_Set(rpc_file=RPC_FILE):
    rpc_file = Path(rpc_file)
    username = os.getenv("TEST_USER", "admin")
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    rpc_root = etree.parse(str(rpc_file), parser).getroot()
    root_name = etree.QName(rpc_root).localname

    if root_name == "rpc":
        operations = [child for child in rpc_root if isinstance(child.tag, str)]
        if len(operations) != 1:
            raise ValueError(
                f"{rpc_file.name} must contain exactly one NETCONF operation."
            )
        operation = operations[0]
    else:
        operation = rpc_root

    client = manager.connect(
        host=OLT_HOST,
        port=OLT_PORT,
        username=username,
        password=OLT_PASSWORD,
        hostkey_verify=False,
    )
    try:
        rpc_result = client.dispatch(operation)
        rpc_result_root = etree.fromstring(rpc_result.xml.encode("utf-8"))
        print(etree.tostring(rpc_result_root, pretty_print=True).decode("utf-8"))

        candidate_target = operation.find(
            f"{{{BASE_NAMESPACE}}}target/{{{BASE_NAMESPACE}}}candidate"
        )
        if etree.QName(operation).localname == "edit-config" and candidate_target is not None:
            commit_result = client.commit()
            commit_root = etree.fromstring(commit_result.xml.encode("utf-8"))
            print(etree.tostring(commit_root, pretty_print=True).decode("utf-8"))
    finally:
        client.close_session()


if __name__ == "__main__":
    RPC_Set()
