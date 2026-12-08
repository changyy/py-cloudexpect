"""A small stateful fake of the EC2 calls cloudexpect uses, per region. Close enough to AWS where it
matters: a new VPC comes with an untagged main route table and default security group; a VPC can't be
deleted while subnets, gateways, route tables or groups are still in it; filters on tags, vpc-id, cidr."""
import itertools


class ApiError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"An error occurred ({code}): {msg or code}")
        self.response = {"Error": {"Code": code}}


_ids = itertools.count(1)


def _id(prefix):
    return f"{prefix}-{next(_ids):08x}"


def _tags(spec, rtype):
    for s in spec or []:
        if s["ResourceType"] == rtype:
            return list(s["Tags"])
    return []


def _match(obj, filters):
    tags = {t["Key"]: t["Value"] for t in obj.get("Tags", [])}
    for f in filters or []:
        name, values = f["Name"], f["Values"]
        if name.startswith("tag:"):
            ok = tags.get(name[4:]) in values
        elif name == "vpc-id":
            ok = obj.get("VpcId") in values
        elif name == "cidr":
            ok = obj.get("CidrBlock") in values
        elif name == "attachment.vpc-id":
            ok = any(a["VpcId"] in values for a in obj.get("Attachments", []))
        elif name == "group-id":
            ok = obj.get("GroupId") in values
        elif name in ("state", "zone-type", "requester-vpc-info.vpc-id", "accepter-vpc-info.vpc-id", "status-code"):
            ok = True
        else:
            raise AssertionError(f"fake: unsupported filter {name}")
        if not ok:
            return False
    return True


class Region:
    def __init__(self, name, cloud):
        self.name, self.cloud = name, cloud
        self.vpcs, self.subnets, self.igws, self.rts, self.sgs, self.rules = {}, {}, {}, {}, {}, {}

    # --- describe
    def describe_availability_zones(self, Filters=None):
        return {"AvailabilityZones": [{"ZoneName": f"{self.name}{z}"} for z in "abc"]}

    def describe_vpcs(self, Filters=None):
        return {"Vpcs": [v for v in self.vpcs.values() if _match(v, Filters)]}

    def describe_subnets(self, Filters=None):
        return {"Subnets": [v for v in self.subnets.values() if _match(v, Filters)]}

    def describe_internet_gateways(self, Filters=None):
        return {"InternetGateways": [v for v in self.igws.values() if _match(v, Filters)]}

    def describe_route_tables(self, Filters=None):
        return {"RouteTables": [v for v in self.rts.values() if _match(v, Filters)]}

    def describe_security_groups(self, Filters=None):
        return {"SecurityGroups": [v for v in self.sgs.values() if _match(v, Filters)]}

    def describe_security_group_rules(self, Filters=None):
        return {"SecurityGroupRules": [v for v in self.rules.values() if _match(v, Filters)]}

    def describe_vpc_peering_connections(self, Filters=None):
        return {"VpcPeeringConnections": []}

    # --- create
    def _hit(self, call):
        self.cloud.calls.append(call)
        if self.cloud.fail_after is not None and len([c for c in self.cloud.calls if c.startswith("create")]) > self.cloud.fail_after:
            raise ApiError("RequestLimitExceeded", "fake: stop here")

    def create_vpc(self, CidrBlock, TagSpecifications=None):
        self._hit("create_vpc")
        vid = _id("vpc")
        self.vpcs[vid] = {"VpcId": vid, "CidrBlock": CidrBlock, "Tags": _tags(TagSpecifications, "vpc")}
        main = _id("rtb")
        self.rts[main] = {"RouteTableId": main, "VpcId": vid, "Associations": [{"Main": True, "RouteTableAssociationId": _id("rtbassoc")}],
                          "Routes": [{"DestinationCidrBlock": CidrBlock}], "Tags": []}
        sg = _id("sg")
        self.sgs[sg] = {"GroupId": sg, "VpcId": vid, "GroupName": "default", "Tags": []}
        return {"Vpc": {"VpcId": vid}}

    def modify_vpc_attribute(self, VpcId, **kw):
        self._need(self.vpcs, VpcId, "InvalidVpcID.NotFound")

    def create_subnet(self, VpcId, CidrBlock, AvailabilityZone, TagSpecifications=None):
        self._hit("create_subnet")
        self._need(self.vpcs, VpcId, "InvalidVpcID.NotFound")
        sid = _id("subnet")
        self.subnets[sid] = {"SubnetId": sid, "VpcId": VpcId, "CidrBlock": CidrBlock, "AvailabilityZone": AvailabilityZone,
                             "Tags": _tags(TagSpecifications, "subnet")}
        return {"Subnet": {"SubnetId": sid}}

    def create_internet_gateway(self, TagSpecifications=None):
        self._hit("create_internet_gateway")
        gid = _id("igw")
        self.igws[gid] = {"InternetGatewayId": gid, "Attachments": [], "Tags": _tags(TagSpecifications, "internet-gateway")}
        return {"InternetGateway": {"InternetGatewayId": gid}}

    def attach_internet_gateway(self, InternetGatewayId, VpcId):
        self.igws[InternetGatewayId]["Attachments"] = [{"VpcId": VpcId, "State": "available"}]

    def create_route_table(self, VpcId, TagSpecifications=None):
        self._hit("create_route_table")
        rid = _id("rtb")
        self.rts[rid] = {"RouteTableId": rid, "VpcId": VpcId, "Associations": [], "Routes": [],
                         "Tags": _tags(TagSpecifications, "route-table")}
        return {"RouteTable": {"RouteTableId": rid}}

    def create_route(self, RouteTableId, DestinationCidrBlock, GatewayId):
        self.rts[RouteTableId]["Routes"].append({"DestinationCidrBlock": DestinationCidrBlock, "GatewayId": GatewayId})

    def associate_route_table(self, RouteTableId, SubnetId):
        self.rts[RouteTableId]["Associations"].append({"SubnetId": SubnetId, "RouteTableAssociationId": _id("rtbassoc")})

    def create_security_group(self, GroupName, VpcId, Description, TagSpecifications=None):
        self._hit("create_security_group")
        gid = _id("sg")
        self.sgs[gid] = {"GroupId": gid, "VpcId": VpcId, "GroupName": GroupName, "Tags": _tags(TagSpecifications, "security-group")}
        self.rules[_id("sgr")] = {"GroupId": gid, "IsEgress": True, "IpProtocol": "-1", "CidrIpv4": "0.0.0.0/0"}
        return {"GroupId": gid}

    def authorize_security_group_ingress(self, GroupId, IpPermissions, TagSpecifications=None):
        for p in IpPermissions:
            for r in p["IpRanges"]:
                rid = _id("sgr")
                self.rules[rid] = {"SecurityGroupRuleId": rid, "GroupId": GroupId, "IsEgress": False,
                                   "IpProtocol": p["IpProtocol"], "FromPort": p["FromPort"], "ToPort": p["ToPort"],
                                   "CidrIpv4": r["CidrIp"]}

    def revoke_security_group_ingress(self, GroupId, SecurityGroupRuleIds):
        for rid in SecurityGroupRuleIds:
            self.rules.pop(rid)

    # --- delete
    def _need(self, table, key, code):
        if key not in table:
            raise ApiError(code)

    def disassociate_route_table(self, AssociationId):
        for rt in self.rts.values():
            rt["Associations"] = [a for a in rt["Associations"] if a.get("RouteTableAssociationId") != AssociationId]

    def delete_route_table(self, RouteTableId):
        if any(a.get("SubnetId") for a in self.rts[RouteTableId]["Associations"]):
            raise ApiError("DependencyViolation", "route table still associated")
        del self.rts[RouteTableId]

    def detach_internet_gateway(self, InternetGatewayId, VpcId):
        self.igws[InternetGatewayId]["Attachments"] = []

    def delete_internet_gateway(self, InternetGatewayId):
        if self.igws[InternetGatewayId]["Attachments"]:
            raise ApiError("DependencyViolation", "still attached")
        del self.igws[InternetGatewayId]

    def delete_subnet(self, SubnetId):
        del self.subnets[SubnetId]

    def delete_security_group(self, GroupId):
        del self.sgs[GroupId]
        for rid in [k for k, r in self.rules.items() if r["GroupId"] == GroupId]:
            del self.rules[rid]

    def delete_vpc(self, VpcId):
        busy = ([s for s in self.subnets.values() if s["VpcId"] == VpcId]
                + [g for g in self.igws.values() if any(a["VpcId"] == VpcId for a in g["Attachments"])]
                + [r for r in self.rts.values() if r["VpcId"] == VpcId and not any(a.get("Main") for a in r["Associations"])]
                + [g for g in self.sgs.values() if g["VpcId"] == VpcId and g["GroupName"] != "default"])
        if busy:
            raise ApiError("DependencyViolation", f"{len(busy)} dependencies")
        del self.vpcs[VpcId]
        for t in (self.rts, self.sgs):
            for k in [k for k, v in t.items() if v.get("VpcId") == VpcId]:
                del t[k]


class STS:
    def __init__(self, account):
        self.account = account

    def get_caller_identity(self):
        return {"Account": self.account, "Arn": f"arn:aws:sts::{self.account}:assumed-role/build/me"}


class Cloud:
    def __init__(self, account="111111111111"):
        self.account = account
        self.regions = {}
        self.calls = []
        self.fail_after = None

    def __call__(self, service, region):
        if service == "sts":
            return STS(self.account)
        return self.regions.setdefault(region, Region(region, self))

    def count(self):
        return sum(len(r.vpcs) + len(r.subnets) + len(r.igws) for r in self.regions.values())
