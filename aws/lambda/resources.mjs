import * as acm from "@aws-sdk/client-acm";
import * as ec2 from "@aws-sdk/client-ec2";
import * as rds from "@aws-sdk/client-rds";
import { DAY, each, Findings, list, pages } from "./tools.mjs";

/** What costs money without being used, and what is not protected. */
export default async function resources({ options, regions }) {
  const found = new Findings("aws-resources");
  await each(regions, 6, (region) => found.part(region, [region], async () => {
    const net = new ec2.EC2Client({ region });
    const disks = await pages(net, ec2.DescribeVolumesCommand, { Filters: [{ Name: "status", Values: ["available"] }] }, "Volumes");
    if (disks.length) found.add(`disks:${region}`, `${disks.length} unused ${disks.length === 1 ? "disk" : "disks"} in ${region}`, `${disks.reduce((n, d) => n + (d.Size ?? 0), 0)} GB that you pay for, attached to nothing: ${list(disks.map((d) => d.VolumeId))}.`);
    const { Addresses = [] } = await net.send(new ec2.DescribeAddressesCommand({}));
    const idle = Addresses.filter((a) => !a.AssociationId);
    if (idle.length) found.add(`addresses:${region}`, `${idle.length} unused IP ${idle.length === 1 ? "address" : "addresses"} in ${region}`, `You pay for them although nothing uses them: ${list(idle.map((a) => a.PublicIp))}.`);
    for (const d of await pages(new rds.RDSClient({ region }), rds.DescribeDBInstancesCommand, {}, "DBInstances", ["Marker", "Marker"])) {
      if (d.BackupRetentionPeriod === 0 && !d.ReadReplicaSourceDBInstanceIdentifier) found.add(`backup:${region}:${d.DBInstanceIdentifier}`, `The database ${d.DBInstanceIdentifier} has no automatic backups`, `${d.Engine} in ${region}. If it breaks, its data is gone.`);
    }
    for (const c of await pages(new acm.ACMClient({ region }), acm.ListCertificatesCommand, { CertificateStatuses: ["ISSUED"] }, "CertificateSummaryList")) {
      if (c.InUse && c.NotAfter && c.NotAfter - Date.now() < options.cert_days * DAY) found.add(`certificate:${region}:${c.CertificateArn.split("/").pop()}`, `The certificate for ${c.DomainName} ends soon`, `It ends on ${c.NotAfter.toISOString().slice(0, 10)} and was not renewed by itself. ${region}.`);
    }
  }));
  return found;
}
