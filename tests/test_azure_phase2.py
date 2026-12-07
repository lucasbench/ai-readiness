"""Azure scan, phase 2: network security groups, VMs and Azure SQL, against a made-up subscription."""
import json

from aiready import rules
from aiready.azure import Arm, collect_azure, first_internet_rule
from aiready.azure_rules import azure_findings
from aiready.report import render

from test_azure import NOW, RG, SUB, FakeArmSession, gets, res


def rule(name, priority, port, source="*", access="Allow", direction="Inbound", ports=None):
    props = {"priority": priority, "access": access, "direction": direction, "protocol": "Tcp",
             "sourceAddressPrefix": source}
    props.update({"destinationPortRanges": ports} if ports else {"destinationPortRange": port})
    return {"name": name, "properties": props}


OPEN_NSG = res("open-nsg", "net-rg", securityRules=[
    rule("allow-rdp", 100, "3389", source="Internet"),
    rule("deny-ssh", 110, "22", access="Deny"),
    rule("allow-ssh", 120, "22"),                                   # loses to deny-ssh
    rule("allow-db", 130, None, source="0.0.0.0/0", ports=["1433", "3000-3400"]),
    rule("outbound-any", 140, "*", direction="Outbound"),
])
OFFICE_NSG = res("office-nsg", "net-rg", securityRules=[rule("rdp-office", 100, "3389", source="203.0.113.10")])


def sid(name):
    return f"{RG}/net-rg/providers/x/{name}".lower()


VNET = res("core-vnet", "net-rg", subnets=[
    {"id": sid("core-vnet") + "/subnets/app", "name": "app",
     "properties": {"networkSecurityGroup": {"id": OPEN_NSG["id"]}}},
    {"id": sid("core-vnet") + "/subnets/db", "name": "db", "properties": {}},
    {"id": sid("core-vnet") + "/subnets/AzureBastionSubnet", "name": "AzureBastionSubnet", "properties": {}},
])
PIPS = [dict(res("pip-std", "net-rg"), sku={"name": "Standard"}), dict(res("pip-basic", "net-rg"), sku={"name": "Basic"})]


def nic(name, vm, subnet, pip=None, nsg=None):
    ipc = {"properties": {"subnet": {"id": sid("core-vnet") + f"/subnets/{subnet}"},
                          **({"publicIPAddress": {"id": PIPS[0 if pip == 'std' else 1]['id']}} if pip else {})}}
    return res(name, "vm-rg", virtualMachine={"id": vm_id(vm).upper()},       # ids differ in case on purpose
               ipConfigurations=[ipc], **({"networkSecurityGroup": {"id": nsg}} if nsg else {}))


def vm_id(name):
    return f"{RG}/vm-rg/providers/x/{name}"


NICS = [nic("nic1", "vm-web", "app", "std"),                               # subnet NSG opens RDP
        nic("nic2", "vm-office", "app", "std", OFFICE_NSG["id"]),          # NIC NSG closes it again
        nic("nic3", "vm-old", "db", "basic"),                              # no NSG + Basic IP: all open
        nic("nic4", "vm-std", "db", "std"),                                # no NSG + Standard IP: closed
        nic("nic5", "vm-private", "db")]
VMS = [res("vm-web", "vm-rg", securityProfile={"securityType": "TrustedLaunch", "encryptionAtHost": True}),
       res("vm-office", "vm-rg"), res("vm-old", "vm-rg"), res("vm-std", "vm-rg"), res("vm-private", "vm-rg")]

SQL_OPEN = res("sql-open", "data-rg", publicNetworkAccess="Enabled", minimalTlsVersion="1.0")
SQL_GOOD = res("sql-good", "data-rg", publicNetworkAccess="Disabled", minimalTlsVersion="1.2")
SQL_HIDDEN = res("sql-hidden", "data-rg", minimalTlsVersion="1.2")


def fw(name, start, end):
    return {"name": name, "properties": {"startIpAddress": start, "endIpAddress": end}}


def phase2_gets():
    g = gets({"VirtualMachines": "Free", "SqlServers": "Standard"})
    o, k = SQL_OPEN["id"], SQL_GOOD["id"]
    g.update({
        f"{o}/firewallRules": {"value": [fw("AllowAll", "0.0.0.0", "255.255.255.255"),
                                         fw("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")]},
        f"{o}/azureADOnlyAuthentications": {"value": [{"properties": {"azureADOnlyAuthentication": False}}]},
        f"{o}/auditingSettings/default": {"properties": {"state": "Disabled"}},
        f"{o}/databases": {"value": [{"name": "master"}, {"name": "appdb"}, {"name": "logdb"}]},
        f"{o}/databases/appdb/transparentDataEncryption": {"value": [{"properties": {"state": "Disabled"}}]},
        f"{o}/databases/logdb/transparentDataEncryption": {"value": [{"properties": {"state": "Enabled"}}]},
        f"{k}/firewallRules": {"value": [fw("office", "203.0.113.10", "203.0.113.10")]},
        f"{k}/azureADOnlyAuthentications": {"value": [{"properties": {"azureADOnlyAuthentication": True}}]},
        f"{k}/auditingSettings/default": {"properties": {"state": "Enabled"}},
        f"{k}/databases": {"value": [{"name": "appdb"}]},
        f"{k}/databases/appdb/transparentDataEncryption": {"value": [{"properties": {"state": "Enabled"}}]},
    })
    return g


ROWS = {"networksecuritygroups": [OPEN_NSG, OFFICE_NSG], "virtualnetworks": [VNET],
        "networkinterfaces": NICS, "publicipaddresses": PIPS, "virtualmachines": VMS,
        "sql/servers": [SQL_OPEN, SQL_GOOD, SQL_HIDDEN]}


def scan():
    session = FakeArmSession(phase2_gets(), ROWS)
    return collect_azure(Arm("fake-token", session=session), now=NOW)


def by_id(az):
    return {f.id: f for f in azure_findings(az)}


def test_first_matching_rule_by_priority_decides():
    rules_ = OPEN_NSG["properties"]["securityRules"]
    assert first_internet_rule(rules_, 3389) == "allow-rdp"
    assert first_internet_rule(rules_, 22) is None          # deny at 110 beats allow at 120
    assert first_internet_rule(rules_, 3306) == "allow-db"  # inside 3000-3400
    assert first_internet_rule(rules_, 8080) is None        # the outbound rule doesn't count
    assert first_internet_rule(OFFICE_NSG["properties"]["securityRules"], 3389) is None


def test_vm_exposure_follows_every_nsg_on_the_path():
    vms = {v["name"]: v for v in scan()["vms"]}
    assert vms["vm-web"]["exposed_ports"] == [3389]
    assert vms["vm-office"]["exposed_ports"] == [] and vms["vm-office"]["public_ip"]
    assert vms["vm-old"]["exposed_ports"] == [22, 3389, 5985, 5986]
    assert vms["vm-std"]["exposed_ports"] == [] and vms["vm-std"]["public_ip"]
    assert not vms["vm-private"]["public_ip"]


def test_network_vm_sql_findings():
    f = by_id(scan())
    assert f["AZ-NW-01"].items == ["net-rg/open-nsg: rule 'allow-rdp' (RDP 3389)"]
    assert f["AZ-NW-02"].items == ["net-rg/open-nsg: rule 'allow-db' (SQL Server 1433, MySQL 3306)"]
    assert f["AZ-NW-03"].items == ["net-rg/core-vnet/db"]              # the Bastion subnet is exempt
    assert f["AZ-VM-01"].severity == "high" and f["AZ-VM-01"].items == ["vm-rg/vm-web", "vm-rg/vm-old"]
    assert "RDP 3389" in f["AZ-VM-01"].evidence[0]
    assert f["AZ-VM-02"].items == ["vm-rg/vm-office", "vm-rg/vm-std"]
    assert "vm-rg/vm-web" not in f["AZ-VM-03"].items and len(f["AZ-VM-03"].items) == 4
    assert f["AZ-SQL-01"].items == ["data-rg/sql-open"] and f["AZ-SQL-02"].items == ["data-rg/sql-open"]
    for fid in ("AZ-SQL-03", "AZ-SQL-04", "AZ-SQL-05"):
        assert f[fid].items == ["data-rg/sql-open"], fid
    assert f["AZ-SQL-06"].items == ["data-rg/sql-open/appdb"]
    assert "sql-hidden" in f["AZ-SQL-01x"].evidence[0]                 # no access: a note, not a pass
    assert f["AZ-DF-04"].items == ["Made-up Production"] and "AZ-DF-05" not in f


def test_phase1_snapshots_still_render():
    az = scan()
    for key in ("network", "vms", "sql_servers"):
        del az[key]
    assert not any(k.startswith(("AZ-NW", "AZ-VM", "AZ-SQL")) for k in by_id(az))


def test_network_error_is_a_note_and_vms_still_checked():
    session = FakeArmSession(phase2_gets(), {**ROWS, "networksecuritygroups": None})
    az = collect_azure(Arm("t", session=session), now=NOW)
    f = by_id(az)
    assert "AZ-NW-00x" in f and "AZ-VM-03" in f


def test_report_lists_phase2_and_keeps_no_ip_addresses():
    az = scan()
    snap = {"schema": 1, "collected_at": NOW.isoformat(), "azure": az}
    html = render(snap, rules.evaluate(snap))
    assert "network security groups, virtual machines" in html and "vm-rg/vm-old" in html
    assert "203.0.113.10" not in json.dumps(az)
