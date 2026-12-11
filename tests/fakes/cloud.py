"""A small stateful fake of the EC2 calls cloudexpect uses, per region. Close enough to AWS where it
matters: a new VPC comes with an untagged main route table and default security group; a VPC can't be
deleted while subnets, gateways, route tables or groups are still in it; filters on tags, vpc-id, cidr."""
import fnmatch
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
        elif name == "instance-state-name":
            ok = obj["State"]["Name"] in values
        elif name == "name":
            ok = any(fnmatch.fnmatchcase(obj.get("Name", ""), v) for v in values)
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
        self.extra = []       # (arn path, tags) of other tagged resources, e.g. ("volume/vol-1", [...])
        self.instances, self.images, self.addresses = {}, {}, {}

    # --- machines (launched by the tests: cloudexpect only reads them)
    def add_image(self, name, created, owner="self"):
        iid = _id("ami")
        self.images[iid] = {"ImageId": iid, "Name": name, "CreationDate": created, "OwnerId": owner, "State": "available"}
        return iid

    def launch(self, vpc, az, image, itype="t4g.small", tags=(), state="running", checks=("ok", "ok"), tokens="required", ip=None):
        iid = _id("i")
        self.instances[iid] = {"InstanceId": iid, "VpcId": vpc, "ImageId": image, "InstanceType": itype,
                               "Placement": {"AvailabilityZone": f"{self.name}{az}"}, "State": {"Name": state},
                               "MetadataOptions": {"HttpTokens": tokens}, "_checks": checks,
                               "PrivateIpAddress": ip or f"10.0.{len(self.instances) // 250}.{len(self.instances) % 250 + 4}",
                               "Tags": [{"Key": k, "Value": v} for k, v in dict(tags).items()]}
        return iid

    def describe_instances(self, Filters=None, NextToken=None, InstanceIds=None):
        self._settle()
        found = [{k: v for k, v in i.items() if not k.startswith("_")} for i in self.instances.values()
                 if _match(i, Filters) and (InstanceIds is None or i["InstanceId"] in InstanceIds)]
        page = 2                         # small pages, so the caller must follow NextToken
        start = int(NextToken or 0)
        more = start + page < len(found)
        out = {"Reservations": [{"Instances": found[start:start + page]}]}
        if more:
            out["NextToken"] = str(start + page)
        return out

    def describe_instance_status(self, InstanceIds, IncludeAllInstances=False):
        return {"InstanceStatuses": [
            {"InstanceId": i, "InstanceState": {"Name": self.instances[i]["State"]["Name"]},
             "InstanceStatus": {"Status": self.instances[i]["_checks"][0]},
             "SystemStatus": {"Status": self.instances[i]["_checks"][1]}} for i in InstanceIds]}

    def describe_images(self, Owners=None, Filters=None, ImageIds=None):
        return {"Images": [i for i in self.images.values() if _match(i, Filters)
                           and (not Owners or i["OwnerId"] in Owners) and (ImageIds is None or i["ImageId"] in ImageIds)]}

    # --- machines launched by apply (built and removed by cloudexpect)
    def run_instances(self, ImageId, InstanceType, MinCount, MaxCount, NetworkInterfaces, BlockDeviceMappings,
                      MetadataOptions, TagSpecifications, IamInstanceProfile=None, KeyName=None):
        self._hit("create_instance")
        if ImageId not in self.images:
            raise ApiError("InvalidAMIID.NotFound", ImageId)
        nic = NetworkInterfaces[0]
        subnet = self.subnets[nic["SubnetId"]]
        assert all(g in self.sgs for g in nic["Groups"]), "fake: unknown security group"
        iid = _id("i")
        self.instances[iid] = {"InstanceId": iid, "VpcId": subnet["VpcId"], "SubnetId": subnet["SubnetId"],
                               "ImageId": ImageId, "InstanceType": InstanceType,
                               "Placement": {"AvailabilityZone": subnet["AvailabilityZone"]}, "State": {"Name": "pending"},
                               "MetadataOptions": {"HttpTokens": MetadataOptions["HttpTokens"]}, "_checks": ("ok", "ok"),
                               "PrivateIpAddress": f"10.0.9.{len(self.instances) + 4}", "_launch": {
                                   "nic": nic, "disks": BlockDeviceMappings, "profile": IamInstanceProfile, "key": KeyName,
                                   "tagged": sorted(t["ResourceType"] for t in TagSpecifications)},
                               "Tags": _tags(TagSpecifications, "instance")}
        return {"Instances": [{"InstanceId": iid}]}

    def _settle(self):                   # what was pending a moment ago is running now; shutting-down is gone
        for i in self.instances.values():
            if "_launch" not in i:       # machines a test placed keep the state it gave them
                continue
            i["State"]["Name"] = {"pending": "running", "shutting-down": "terminated"}.get(i["State"]["Name"], i["State"]["Name"])

    def start_instances(self, InstanceIds):
        for i in InstanceIds:
            self.instances[i]["State"]["Name"] = "pending"
            self.instances[i].setdefault("_launch", {})

    def terminate_instances(self, InstanceIds):
        for i in InstanceIds:
            self.instances[i]["State"]["Name"] = "shutting-down"
            for a in self.addresses.values():
                if a.get("InstanceId") == i:
                    a.pop("InstanceId"), a.pop("AssociationId")

    def describe_addresses(self, Filters=None):
        return {"Addresses": [dict(a) for a in self.addresses.values() if _match(a, Filters)]}

    def allocate_address(self, Domain, TagSpecifications=None):
        self._hit("create_address")
        alloc = _id("eipalloc")
        self.addresses[alloc] = {"AllocationId": alloc, "PublicIp": f"203.0.113.{len(self.addresses) + 10}",
                                 "Domain": Domain, "Tags": _tags(TagSpecifications, "elastic-ip")}
        return {"AllocationId": alloc}

    def associate_address(self, AllocationId, InstanceId, AllowReassociation=False):
        if self.instances[InstanceId]["State"]["Name"] != "running":
            raise ApiError("IncorrectInstanceState", "not running")
        self.addresses[AllocationId].update(InstanceId=InstanceId, AssociationId=_id("eipassoc"))

    def disassociate_address(self, AssociationId):
        for a in self.addresses.values():
            if a.get("AssociationId") == AssociationId:
                a.pop("InstanceId"), a.pop("AssociationId")
                return
        raise ApiError("InvalidAssociationID.NotFound", f"The association ID '{AssociationId}' does not exist")

    def release_address(self, AllocationId):
        if self.addresses[AllocationId].get("AssociationId"):
            raise ApiError("InvalidIPAddress.InUse", "still associated")
        del self.addresses[AllocationId]

    def _busy(self, key, value):
        return [i for i in self.instances.values() if i.get(key) == value and i["State"]["Name"] != "terminated"
                or key == "sg" and value in i.get("_launch", {}).get("nic", {}).get("Groups", [])
                and i["State"]["Name"] != "terminated"]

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

    def describe_vpc_peering_connections(self, Filters=None, VpcPeeringConnectionIds=None):
        out = []
        for pc in self.cloud.peerings.values():
            if self.name not in (pc["_ra"], pc["_rb"]):
                continue
            if VpcPeeringConnectionIds and pc["VpcPeeringConnectionId"] not in VpcPeeringConnectionIds:
                continue
            ok = True
            for f in Filters or []:
                v = {"requester-vpc-info.vpc-id": pc["RequesterVpcInfo"]["VpcId"],
                     "accepter-vpc-info.vpc-id": pc["AccepterVpcInfo"]["VpcId"],
                     "status-code": pc["Status"]["Code"]}.get(f["Name"])
                if f["Name"].startswith("tag:"):
                    v = {t["Key"]: t["Value"] for t in pc["Tags"]}.get(f["Name"][4:])
                ok = ok and v in f["Values"]
            if ok:
                out.append(pc)
        return {"VpcPeeringConnections": out}

    def create_vpc_peering_connection(self, VpcId, PeerVpcId, PeerRegion, TagSpecifications=None):
        self._hit("create_vpc_peering_connection")
        pid = _id("pcx")
        self.cloud.peerings[pid] = {"VpcPeeringConnectionId": pid, "_ra": self.name, "_rb": PeerRegion,
                                    "RequesterVpcInfo": {"VpcId": VpcId}, "AccepterVpcInfo": {"VpcId": PeerVpcId},
                                    "Status": {"Code": "pending-acceptance"},
                                    "Tags": _tags(TagSpecifications, "vpc-peering-connection")}
        return {"VpcPeeringConnection": {"VpcPeeringConnectionId": pid}}

    def accept_vpc_peering_connection(self, VpcPeeringConnectionId):
        pc = self.cloud.peerings.get(VpcPeeringConnectionId)
        if not pc or pc["_rb"] != self.name:
            raise ApiError("InvalidVpcPeeringConnectionID.NotFound")
        pc["Status"]["Code"] = "active"

    def create_tags(self, Resources, Tags):
        for r in Resources:
            if r in self.cloud.peerings:
                have = {t["Key"]: t for t in self.cloud.peerings[r]["Tags"]}
                have.update({t["Key"]: t for t in Tags})
                self.cloud.peerings[r]["Tags"] = list(have.values())

    def delete_vpc_peering_connection(self, VpcPeeringConnectionId):
        del self.cloud.peerings[VpcPeeringConnectionId]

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

    def create_route(self, RouteTableId, DestinationCidrBlock, GatewayId=None, VpcPeeringConnectionId=None):
        if VpcPeeringConnectionId and self.cloud.peerings[VpcPeeringConnectionId]["Status"]["Code"] != "active":
            raise ApiError("InvalidParameterValue", "peering not active")
        self.rts[RouteTableId]["Routes"].append({"DestinationCidrBlock": DestinationCidrBlock, "GatewayId": GatewayId,
                                                 "VpcPeeringConnectionId": VpcPeeringConnectionId})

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
        if self._busy("SubnetId", SubnetId):
            raise ApiError("DependencyViolation", "machines in the subnet")
        del self.subnets[SubnetId]

    def delete_security_group(self, GroupId):
        if self._busy("sg", GroupId):
            raise ApiError("DependencyViolation", "machines use the group")
        del self.sgs[GroupId]
        for rid in [k for k, r in self.rules.items() if r["GroupId"] == GroupId]:
            del self.rules[rid]

    def delete_vpc(self, VpcId):
        busy = ([s for s in self.subnets.values() if s["VpcId"] == VpcId]
                + [g for g in self.igws.values() if any(a["VpcId"] == VpcId for a in g["Attachments"])]
                + [r for r in self.rts.values() if r["VpcId"] == VpcId and not any(a.get("Main") for a in r["Associations"])]
                + [g for g in self.sgs.values() if g["VpcId"] == VpcId and g["GroupName"] != "default"]
                + [p for p in self.cloud.peerings.values() if VpcId in (p["RequesterVpcInfo"]["VpcId"], p["AccepterVpcInfo"]["VpcId"])])
        if busy:
            raise ApiError("DependencyViolation", f"{len(busy)} dependencies")
        del self.vpcs[VpcId]
        for t in (self.rts, self.sgs):
            for k in [k for k, v in t.items() if v.get("VpcId") == VpcId]:
                del t[k]


class Tagging:
    """Resource Groups Tagging API: tagged resources of one region, as ARNs."""
    def __init__(self, region):
        self.r = region

    def get_resources(self, TagFilters, ResourcesPerPage=100, PaginationToken=""):
        if self.r.cloud.tagging_denied:
            raise ApiError("AccessDeniedException", "User: x is not authorized to perform: tag:GetResources because "
                           "no identity-based policy allows the tag:GetResources action")
        want = {f["Key"]: f["Values"] for f in TagFilters}
        items = [(f"vpc/{k}", v) for k, v in self.r.vpcs.items()] + [(f"subnet/{k}", v) for k, v in self.r.subnets.items()] \
            + [(f"internet-gateway/{k}", v) for k, v in self.r.igws.items()] + [(f"route-table/{k}", v) for k, v in self.r.rts.items()] \
            + [(f"security-group/{k}", v) for k, v in self.r.sgs.items()] \
            + [(f"vpc-peering-connection/{k}", v) for k, v in self.r.cloud.peerings.items() if v["_ra"] == self.r.name] \
            + [(f"instance/{k}", v) for k, v in self.r.instances.items()] \
            + [(path, {"Tags": tags}) for path, tags in self.r.extra]
        out = []
        for path, obj in items:
            tags = {t["Key"]: t["Value"] for t in obj.get("Tags", [])}
            if all(tags.get(k) in v for k, v in want.items()):
                out.append({"ResourceARN": f"arn:aws:ec2:{self.r.name}:111111111111:{path}"})
        return {"ResourceTagMappingList": out, "PaginationToken": ""}


class Route53:
    def __init__(self, cloud):
        self.cloud = cloud
        self.zones = {}

    def create_hosted_zone(self, Name, CallerReference, VPC, HostedZoneConfig):
        zid = f"Z{next(_ids):012d}"
        self.zones[zid] = {"Name": Name.rstrip(".") + ".", "vpcs": {(VPC["VPCRegion"], VPC["VPCId"])}, "tags": {}}
        return {"HostedZone": {"Id": f"/hostedzone/{zid}"}}

    def change_tags_for_resource(self, ResourceType, ResourceId, AddTags):
        self.zones[ResourceId]["tags"].update({t["Key"]: t["Value"] for t in AddTags})

    def list_tags_for_resource(self, ResourceType, ResourceId):
        return {"ResourceTagSet": {"Tags": [{"Key": k, "Value": v} for k, v in self.zones[ResourceId]["tags"].items()]}}

    def associate_vpc_with_hosted_zone(self, HostedZoneId, VPC):
        self.zones[HostedZoneId]["vpcs"].add((VPC["VPCRegion"], VPC["VPCId"]))

    def list_hosted_zones_by_vpc(self, VPCId, VPCRegion):
        return {"HostedZoneSummaries": [{"HostedZoneId": zid, "Name": z["Name"]} for zid, z in self.zones.items()
                                        if (VPCRegion, VPCId) in z["vpcs"]]}

    def delete_hosted_zone(self, Id):
        del self.zones[Id]


class ELB:
    """elbv2 of one region: load balancers, listeners, target groups and target health (set by the tests)."""
    def __init__(self, region):
        self.r = region
        self.lbs, self.listeners, self.groups = {}, {}, {}

    def add(self, name, vpc, azs="ab", scheme="internet-facing", type="application", state="active"):
        arn = f"arn:aws:elasticloadbalancing:{self.r.name}:111111111111:loadbalancer/app/{name}/{_id('lb')}"
        self.lbs[name] = {"LoadBalancerArn": arn, "LoadBalancerName": name, "VpcId": vpc, "Scheme": scheme, "Type": type,
                          "State": {"Code": state}, "AvailabilityZones": [{"ZoneName": f"{self.r.name}{z}"} for z in azs]}
        self.listeners[arn] = []
        return arn

    def listen(self, arn, *ports):
        self.listeners[arn] += [{"Port": p} for p in ports]

    def group(self, arn, name, targets):
        """targets: {instance id: state}"""
        garn = f"arn:aws:elasticloadbalancing:{self.r.name}:111111111111:targetgroup/{name}/{_id('tg')}"
        self.groups[garn] = {"TargetGroupArn": garn, "TargetGroupName": name, "LoadBalancerArns": [arn], "_t": dict(targets)}
        return garn

    def describe_load_balancers(self, Names):
        if Names[0] not in self.lbs:
            raise ApiError("LoadBalancerNotFound", f"Load balancers '[{Names[0]}]' not found")
        return {"LoadBalancers": [self.lbs[Names[0]]]}

    def describe_listeners(self, LoadBalancerArn):
        return {"Listeners": self.listeners[LoadBalancerArn]}

    def describe_target_groups(self, LoadBalancerArn):
        return {"TargetGroups": [{k: v for k, v in g.items() if k != "_t"} for g in self.groups.values()
                                 if LoadBalancerArn in g["LoadBalancerArns"]]}

    def describe_target_health(self, TargetGroupArn):
        return {"TargetHealthDescriptions": [{"Target": {"Id": t}, "TargetHealth": {"State": s}}
                                             for t, s in self.groups[TargetGroupArn]["_t"].items()]}


class CloudWatch:
    """get_metric_data: the values the test set per metric name, in `metrics` (a list of values each)."""
    def __init__(self):
        self.metrics, self.queries = {}, []

    def get_metric_data(self, MetricDataQueries, StartTime, EndTime):
        self.queries.append((MetricDataQueries, StartTime, EndTime))
        return {"MetricDataResults": [{"Id": q["Id"], "Values": list(self.metrics.get(q["MetricStat"]["Metric"]["MetricName"], []))}
                                      for q in MetricDataQueries]}


class SSM:
    """Parameters, and Run Command for the probe. A machine answers from its `_probe` state:
    {"pkg": {name: version | "-"}, "svc": {name: state}, "git": {path: (branch, commit, dirty) | "-"}};
    `_managed = False` means no SSM agent; `_status` overrides the command's status (e.g. "Failed")."""
    def __init__(self, cloud):
        self.cloud = cloud
        self.commands = {}
        self.sent = []

    def _instance(self, iid):
        for r in self.cloud.regions.values():
            if iid in r.instances:
                return r.instances[iid]
        return None

    def send_command(self, InstanceIds, DocumentName, Parameters, TimeoutSeconds=None, Comment=""):
        for iid in InstanceIds:
            i = self._instance(iid)
            if i is None or not i.get("_managed", True):
                raise ApiError("InvalidInstanceId", "Instances not in a valid state for account")
        cid = f"cmd-{next(_ids):08x}"
        self.commands[cid] = {"ids": list(InstanceIds), "polls": {}}
        self.sent.append((DocumentName, Parameters["commands"][0]))
        return {"Command": {"CommandId": cid}}

    def get_command_invocation(self, CommandId, InstanceId):
        c = self.commands[CommandId]
        n = c["polls"][InstanceId] = c["polls"].get(InstanceId, 0) + 1
        if n == 1:
            raise ApiError("InvocationDoesNotExist", "not yet")        # as AWS, right after send_command
        if n == 2:
            return {"Status": "InProgress"}
        i = self._instance(InstanceId)
        if i.get("_status", "Success") != "Success":
            return {"Status": i["_status"], "StandardErrorContent": "fake: failed", "StandardOutputContent": ""}
        if "_stdout" in i:                                             # what a script printed there
            return {"Status": "Success", "StandardOutputContent": i["_stdout"]}
        st = i.get("_probe", {})
        out = [f"PKG\t{k}\t{v}" for k, v in st.get("pkg", {}).items()] + [f"SVC\t{k}\t{v}" for k, v in st.get("svc", {}).items()]
        for path, g in st.get("git", {}).items():
            out.append(f"GIT\t{path}\t{g}" if isinstance(g, str) else f"GIT\t{path}\t{g[0]}\t{g[1]}\t{g[2]}")
        return {"Status": "Success", "StandardOutputContent": "\n".join(out) + "\n"}

    def get_parameter(self, Name):
        if Name not in self.cloud.parameters:
            raise ApiError("ParameterNotFound", Name)
        return {"Parameter": {"Name": Name, "Value": self.cloud.parameters[Name]}}


class Pricing:
    """List prices: per instance type (USD/hour) and gp3 (USD per GB-month); anything else has none."""
    HOURLY = {"t4g.small": 0.0168, "t4g.micro": 0.0084}
    GB_MONTH = 0.08

    def get_products(self, ServiceCode, Filters, MaxResults, NextToken=None):
        f = {x["Field"]: x["Value"] for x in Filters}
        if f.get("instanceType") in self.HOURLY:
            usage, unit, usd = "BoxUsage:x", "Hrs", self.HOURLY[f["instanceType"]]
        elif f.get("volumeApiName") == "gp3":
            usage, unit, usd = "EBS:VolumeUsage.gp3", "GB-Mo", self.GB_MONTH
        else:
            return {"PriceList": []}
        return {"PriceList": [{"product": {"attributes": {"usagetype": usage}}, "terms": {"OnDemand": {"t": {
            "priceDimensions": {"d": {"unit": unit, "pricePerUnit": {"USD": str(usd)}}}}}}}]}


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
        self.peerings = {}
        self.route53 = Route53(self)
        self.tagging_denied = False
        self.elbs = {}
        self.parameters = {}
        self.ssm = SSM(self)
        self.cloudwatch = CloudWatch()          # SSM parameters, e.g. an image id published under a name

    def __call__(self, service, region):
        if service == "sts":
            return STS(self.account)
        if service == "elbv2":
            return self.elbs.setdefault(region, ELB(self.regions.setdefault(region, Region(region, self))))
        if service == "ssm":
            return self.ssm
        if service == "cloudwatch":
            return self.cloudwatch
        if service == "route53":
            return self.route53
        if service == "pricing":
            return Pricing()
        if service == "resourcegroupstaggingapi":
            return Tagging(self.regions.setdefault(region, Region(region, self)))
        return self.regions.setdefault(region, Region(region, self))

    def count(self):
        return (sum(len(r.vpcs) + len(r.subnets) + len(r.igws) + len(r.addresses)
                    + len([i for i in r.instances.values() if i["State"]["Name"] not in ("terminated", "shutting-down")])
                    for r in self.regions.values())
                + len(self.peerings) + len(self.route53.zones))
