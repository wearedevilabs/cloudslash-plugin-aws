// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

// Remediate executes a single cloud mutation (or S.A.U. rollback/restore using
// a captured State Capsule in req.Properties) for the resource identified by a
// CRN. Orchestration, approval, saga rollback, and state-capsule persistence
// live in CloudSlash Core's cloud-agnostic S.A.U. layer.
func Remediate(ctx context.Context, req *pb.RemediateRequest) (*pb.RemediateResponse, error) {
	if req == nil {
		return &pb.RemediateResponse{Success: false, Error: "missing remediation request"}, nil
	}
	region, service, typ, account, id := parseCRN(req.Crn)
	if id == "" || account == "" {
		return &pb.RemediateResponse{Success: false, Error: "invalid crn: " + req.Crn}, nil
	}
	if region == "" {
		region = req.Properties["region"]
	}
	if region == "" {
		return &pb.RemediateResponse{Success: false, Error: "resource region is required"}, nil
	}

	action := strings.ToLower(req.Action)
	if err := validateRemediationAction(service, typ, action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	sdkRegion := region
	if sdkRegion == "global" {
		sdkRegion = "us-east-1"
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(sdkRegion))
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}

	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: "cannot verify caller account: " + err.Error()}, nil
	}
	callerAccount := aws.ToString(identity.Account)
	if identity == nil || (account != "current" && callerAccount != account) {
		return &pb.RemediateResponse{Success: false, Error: "credential account does not match resource CRN"}, nil
	}
	props := req.Properties
	if props == nil {
		props = map[string]string{}
	}
	switch service + "/" + typ {
	case "ec2/instance":
		return remediateEC2Instance(ctx, cfg, id, action, props, req.DryRun)
	case "ec2/volume":
		return remediateEBSVolume(ctx, cfg, id, action, props, req.DryRun)
	case "ec2/eip":
		return remediateElasticIP(ctx, cfg, id, action, props, req.DryRun)
	case "rds/db-instance", "rds/instance":
		return remediateRDS(ctx, cfg, id, action, props, req.DryRun)
	case "logs/log-group":
		return remediateLogGroup(ctx, cfg, id, action, props, req.DryRun)
	case "iam/policy":
		return remediateIAMPolicy(ctx, cfg, callerAccount, id, action, props, req.DryRun)
	default:
		return &pb.RemediateResponse{Success: false, Error: fmt.Sprintf("unsupported resource %s/%s", service, typ)}, nil
	}
}

func isRollbackVerb(action string) bool {
	return action == "rollback" || action == "restore" || action == "unquarantine"
}

// encodeEC2Tags serializes user-defined AWS tags (excluding AWS-reserved "aws:*"
// keys) into JSON for storage inside an S.A.U. State Capsule.
func encodeEC2Tags(tags []ec2types.Tag) string {
	if len(tags) == 0 {
		return ""
	}
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		k := aws.ToString(t.Key)
		if k == "" || strings.HasPrefix(strings.ToLower(k), "aws:") {
			continue
		}
		m[k] = aws.ToString(t.Value)
	}
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

// decodeEC2Tags restores user tags from an S.A.U. State Capsule and merges
// additional restoration metadata tags without overwriting original keys.
func decodeEC2Tags(raw string, extras ...ec2types.Tag) []ec2types.Tag {
	merged := make(map[string]string)
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &merged)
	}
	for _, e := range extras {
		k := aws.ToString(e.Key)
		if k != "" {
			if _, exists := merged[k]; !exists {
				merged[k] = aws.ToString(e.Value)
			}
		}
	}
	out := make([]ec2types.Tag, 0, len(merged))
	for k, v := range merged {
		if k == "" || strings.HasPrefix(strings.ToLower(k), "aws:") {
			continue
		}
		out = append(out, ec2types.Tag{Key: aws.String(k), Value: aws.String(v)})
	}
	return out
}

func remediateEC2Instance(ctx context.Context, cfg aws.Config, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("ec2", "instance", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := ec2.NewFromConfig(cfg)

	// S.A.U. Rollback / Restore / Unquarantine
	if isRollbackVerb(action) {
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-ready"}, nil
		}
		// Remove CloudSlash quarantine/purgatory tags.
		_, _ = client.DeleteTags(ctx, &ec2.DeleteTagsInput{
			Resources: []string{id},
			Tags: []ec2types.Tag{
				{Key: aws.String("CloudSlash:Status")},
				{Key: aws.String("CloudSlash:ExpiryDate")},
				{Key: aws.String("CloudSlash:QuarantineDate")},
				{Key: aws.String("CloudSlash:OriginalSGs")},
			},
		})
		// Restore original security groups if captured in state capsule.
		if sgs := strings.TrimSpace(props["original_sgs"]); sgs != "" {
			var groups []string
			for _, g := range strings.Split(sgs, ",") {
				if g = strings.TrimSpace(g); g != "" {
					groups = append(groups, g)
				}
			}
			if len(groups) > 0 {
				_, _ = client.ModifyInstanceAttribute(ctx, &ec2.ModifyInstanceAttributeInput{
					InstanceId: aws.String(id),
					Groups:     groups,
				})
			}
		}
		if _, err := client.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{id}}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: "restored"}, nil
	}

	// Validate termination protection on dry-run.
	out, err := client.DescribeInstanceAttribute(ctx, &ec2.DescribeInstanceAttributeInput{
		InstanceId: aws.String(id),
		Attribute:  ec2types.InstanceAttributeNameDisableApiTermination,
	})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	if out.DisableApiTermination != nil && aws.ToBool(out.DisableApiTermination.Value) {
		return &pb.RemediateResponse{Success: false, Error: "termination protection enabled"}, nil
	}
	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}

	switch action {
	case "start":
		if _, err := client.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{id}}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: "running"}, nil
	default: // "stop", "terminate", "delete"
		// Capture pre-change security groups & state into S.A.U. State Capsule.
		var sgIDs []string
		prevState := ""
		if desc, dErr := client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{id}}); dErr == nil && len(desc.Reservations) > 0 && len(desc.Reservations[0].Instances) > 0 {
			inst := desc.Reservations[0].Instances[0]
			if inst.State != nil {
				prevState = string(inst.State.Name)
			}
			for _, g := range inst.SecurityGroups {
				if gid := aws.ToString(g.GroupId); gid != "" {
					sgIDs = append(sgIDs, gid)
				}
			}
		}
		if _, err := client.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{id},
			Tags: []ec2types.Tag{
				{Key: aws.String("CloudSlash:Status"), Value: aws.String("Purgatory")},
				{Key: aws.String("CloudSlash:ExpiryDate"), Value: aws.String(time.Now().AddDate(0, 0, 30).Format("2006-01-02"))},
			},
		}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		capsule := map[string]string{
			"instance_id":     id,
			"region":          cfg.Region,
			"previous_state":  prevState,
			"original_sgs":    strings.Join(sgIDs, ","),
			"rollback_action": "restore",
		}
		if action == "terminate" || action == "delete" {
			if _, err := client.TerminateInstances(ctx, &ec2.TerminateInstancesInput{InstanceIds: []string{id}}); err != nil {
				return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
			}
			return &pb.RemediateResponse{Success: true, Status: "terminated", Snapshot: capsule}, nil
		}
		if _, err := client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{id}}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: "stopped", Snapshot: capsule}, nil
	}
}

func remediateEBSVolume(ctx context.Context, cfg aws.Config, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("ec2", "volume", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := ec2.NewFromConfig(cfg)

	// S.A.U. Rollback / Restore: revert gp3->gp2 OR recreate deleted volume from its safety snapshot!
	if isRollbackVerb(action) {
		if prevType := strings.ToLower(props["previous_type"]); prevType == "gp2" {
			if dryRun {
				return &pb.RemediateResponse{Success: true, Status: "rollback-gp2-ready"}, nil
			}
			if _, err := client.ModifyVolume(ctx, &ec2.ModifyVolumeInput{
				VolumeId:   aws.String(id),
				VolumeType: ec2types.VolumeTypeGp2,
			}); err != nil {
				return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
			}
			return &pb.RemediateResponse{Success: true, Status: "reverted-to-gp2"}, nil
		}
		snapID := strings.TrimSpace(props["snapshot_id"])
		az := strings.TrimSpace(props["availability_zone"])
		if snapID == "" || az == "" {
			return &pb.RemediateResponse{Success: false, Error: "cannot restore EBS volume: missing snapshot_id or availability_zone in state capsule"}, nil
		}
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-from-snapshot-ready"}, nil
		}
		volType := ec2types.VolumeTypeGp3
		if vt := strings.ToLower(props["volume_type"]); vt != "" {
			volType = ec2types.VolumeType(vt)
		}
		restoredTags := decodeEC2Tags(props["original_tags"],
			ec2types.Tag{Key: aws.String("RestoredBy"), Value: aws.String("CloudSlash-SAU")},
			ec2types.Tag{Key: aws.String("OriginalVolumeId"), Value: aws.String(id)},
		)
		input := &ec2.CreateVolumeInput{
			SnapshotId:       aws.String(snapID),
			AvailabilityZone: aws.String(az),
			VolumeType:       volType,
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeVolume,
				Tags:         restoredTags,
			}},
		}
		if props["encrypted"] == "true" {
			input.Encrypted = aws.Bool(true)
			if kms := strings.TrimSpace(props["kms_key_id"]); kms != "" {
				input.KmsKeyId = aws.String(kms)
			}
		}
		created, err := client.CreateVolume(ctx, input)
		if err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{
			Success:  true,
			Status:   "restored-from-snapshot",
			Snapshot: map[string]string{"restored_volume_id": aws.ToString(created.VolumeId), "snapshot_id": snapID},
		}, nil
	}

	// Live zero-downtime gp2 -> gp3 migration
	if action == "shrink" || action == "migrate-gp3" {
		out, err := client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
		if err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		if len(out.Volumes) != 1 || out.Volumes[0].VolumeType != ec2types.VolumeTypeGp2 {
			return &pb.RemediateResponse{Success: false, Error: "volume must exist and be gp2 to migrate to gp3"}, nil
		}
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
		}
		if _, err := client.ModifyVolume(ctx, &ec2.ModifyVolumeInput{
			VolumeId:   aws.String(id),
			VolumeType: ec2types.VolumeTypeGp3,
		}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{
			Success: true,
			Status:  "migrating-to-gp3",
			Snapshot: map[string]string{
				"volume_id":       id,
				"region":          cfg.Region,
				"previous_type":   "gp2",
				"rollback_action": "rollback",
			},
		}, nil
	}

	// Validate not in-use on dry-run.
	out, err := client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	if len(out.Volumes) != 1 || out.Volumes[0].State != ec2types.VolumeStateAvailable {
		return &pb.RemediateResponse{Success: false, Error: "volume must exist and be available"}, nil
	}
	vol := out.Volumes[0]
	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}

	origTagsJSON := encodeEC2Tags(vol.Tags)
	snapTags := decodeEC2Tags(origTagsJSON,
		ec2types.Tag{Key: aws.String("CreatedBy"), Value: aws.String("CloudSlash")},
		ec2types.Tag{Key: aws.String("SourceVolume"), Value: aws.String(id)},
	)
	// Safety snapshot before delete.
	snap, err := client.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{
		VolumeId:    aws.String(id),
		Description: aws.String(fmt.Sprintf("CloudSlash safety snapshot for %s", id)),
		TagSpecifications: []ec2types.TagSpecification{
			{
				ResourceType: ec2types.ResourceTypeSnapshot,
				Tags:         snapTags,
			},
		},
	})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}

	if snap.SnapshotId == nil || *snap.SnapshotId == "" {
		return &pb.RemediateResponse{Success: false, Error: "safety snapshot ID missing; volume retained"}, nil
	}
	if err := ec2.NewSnapshotCompletedWaiter(client).Wait(ctx, &ec2.DescribeSnapshotsInput{SnapshotIds: []string{*snap.SnapshotId}}, 10*time.Minute); err != nil {
		return &pb.RemediateResponse{Success: false, Error: "safety snapshot did not complete; volume retained: " + err.Error()}, nil
	}
	if _, err := client.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: aws.String(id)}); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}

	capsule := map[string]string{
		"volume_id":         id,
		"region":            cfg.Region,
		"snapshot_id":       aws.ToString(snap.SnapshotId),
		"availability_zone": aws.ToString(vol.AvailabilityZone),
		"volume_type":       string(vol.VolumeType),
		"size_gib":          fmt.Sprintf("%d", aws.ToInt32(vol.Size)),
		"encrypted":         fmt.Sprintf("%v", aws.ToBool(vol.Encrypted)),
		"kms_key_id":        aws.ToString(vol.KmsKeyId),
		"rollback_action":   "rollback",
	}
	if origTagsJSON != "" {
		capsule["original_tags"] = origTagsJSON
	}
	return &pb.RemediateResponse{
		Success:  true,
		Status:   "deleted",
		Snapshot: capsule,
	}, nil
}

func remediateRDS(ctx context.Context, cfg aws.Config, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("rds", "db-instance", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := rds.NewFromConfig(cfg)

	// S.A.U. Rollback / Restore: restart stopped DB OR restore deleted DB from its final snapshot!
	if isRollbackVerb(action) {
		if snapID := strings.TrimSpace(props["final_snapshot_id"]); snapID != "" {
			if dryRun {
				return &pb.RemediateResponse{Success: true, Status: "rollback-from-snapshot-ready"}, nil
			}
			in := &rds.RestoreDBInstanceFromDBSnapshotInput{
				DBInstanceIdentifier: aws.String(id),
				DBSnapshotIdentifier: aws.String(snapID),
			}
			if cls := strings.TrimSpace(props["instance_class"]); cls != "" {
				in.DBInstanceClass = aws.String(cls)
			}
			if _, err := client.RestoreDBInstanceFromDBSnapshot(ctx, in); err != nil {
				return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
			}
			return &pb.RemediateResponse{Success: true, Status: "restoring-from-snapshot"}, nil
		}
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-start-ready"}, nil
		}
		if out, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: aws.String(id)}); err == nil && len(out.DBInstances) == 1 {
			_, _ = client.RemoveTagsFromResource(ctx, &rds.RemoveTagsFromResourceInput{
				ResourceName: out.DBInstances[0].DBInstanceArn,
				TagKeys:      []string{"CloudSlash:Status", "CloudSlash:QuarantineDate"},
			})
		}
		if _, err := client.StartDBInstance(ctx, &rds.StartDBInstanceInput{DBInstanceIdentifier: aws.String(id)}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: "restored"}, nil
	}

	// Validate deletion protection on dry-run.
	out, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: aws.String(id)})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	if len(out.DBInstances) != 1 {
		return &pb.RemediateResponse{Success: false, Error: "database instance not found"}, nil
	}
	db := out.DBInstances[0]
	if action == "delete" && aws.ToBool(db.DeletionProtection) {
		return &pb.RemediateResponse{Success: false, Error: "deletion protection enabled"}, nil
	}
	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}

	switch action {
	case "start":
		if _, err := client.StartDBInstance(ctx, &rds.StartDBInstanceInput{DBInstanceIdentifier: aws.String(id)}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: "running"}, nil
	default: // "stop", "delete"
		if action == "delete" {
			snapID := "cloudslash-final-" + id
			if _, err := client.DeleteDBInstance(ctx, &rds.DeleteDBInstanceInput{
				DBInstanceIdentifier:      aws.String(id),
				SkipFinalSnapshot:         aws.Bool(false),
				FinalDBSnapshotIdentifier: aws.String(snapID),
			}); err != nil {
				return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
			}
			return &pb.RemediateResponse{
				Success: true,
				Status:  "deleted",
				Snapshot: map[string]string{
					"db_instance_id":    id,
					"region":            cfg.Region,
					"final_snapshot_id": snapID,
					"instance_class":    aws.ToString(db.DBInstanceClass),
					"rollback_action":   "rollback",
				},
			}, nil
		}
		if _, err := client.AddTagsToResource(ctx, &rds.AddTagsToResourceInput{
			ResourceName: db.DBInstanceArn,
			Tags:         []rdstypes.Tag{{Key: aws.String("CloudSlash:Status"), Value: aws.String("Purgatory")}},
		}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		if _, err := client.StopDBInstance(ctx, &rds.StopDBInstanceInput{DBInstanceIdentifier: aws.String(id)}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{
			Success: true,
			Status:  "stopped",
			Snapshot: map[string]string{
				"db_instance_id":  id,
				"region":          cfg.Region,
				"rollback_action": "restore",
			},
		}, nil
	}
}

func remediateElasticIP(ctx context.Context, cfg aws.Config, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("ec2", "eip", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := ec2.NewFromConfig(cfg)

	if isRollbackVerb(action) {
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-allocate-ready"}, nil
		}
		restoredTags := decodeEC2Tags(props["original_tags"],
			ec2types.Tag{Key: aws.String("RestoredBy"), Value: aws.String("CloudSlash-SAU")},
		)
		in := &ec2.AllocateAddressInput{
			Domain: ec2types.DomainTypeVpc,
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeElasticIp,
				Tags:         restoredTags,
			}},
		}
		if ip := strings.TrimSpace(props["public_ip"]); ip != "" {
			in.Address = aws.String(ip)
		}
		alloc, err := client.AllocateAddress(ctx, in)
		if err != nil && in.Address != nil {
			// Fallback to fresh VPC EIP if the exact historical IP is no longer recoverable.
			in.Address = nil
			alloc, err = client.AllocateAddress(ctx, in)
		}
		if err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{
			Success:  true,
			Status:   "reallocated",
			Snapshot: map[string]string{"allocation_id": aws.ToString(alloc.AllocationId), "public_ip": aws.ToString(alloc.PublicIp)},
		}, nil
	}

	out, err := client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{AllocationIds: []string{id}})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	if len(out.Addresses) != 1 {
		return &pb.RemediateResponse{Success: false, Error: "elastic IP not found"}, nil
	}
	addr := out.Addresses[0]
	if aws.ToString(addr.AssociationId) != "" {
		return &pb.RemediateResponse{Success: false, Error: "elastic IP is currently associated; refusing to release"}, nil
	}
	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}
	origTagsJSON := encodeEC2Tags(addr.Tags)
	if _, err := client.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: aws.String(id)}); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	capsule := map[string]string{
		"allocation_id":   id,
		"public_ip":       aws.ToString(addr.PublicIp),
		"domain":          string(addr.Domain),
		"region":          cfg.Region,
		"rollback_action": "rollback",
	}
	if origTagsJSON != "" {
		capsule["original_tags"] = origTagsJSON
	}
	return &pb.RemediateResponse{
		Success:  true,
		Status:   "released",
		Snapshot: capsule,
	}, nil
}

func remediateLogGroup(ctx context.Context, cfg aws.Config, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("logs", "log-group", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := cloudwatchlogs.NewFromConfig(cfg)

	if isRollbackVerb(action) {
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-retention-ready"}, nil
		}
		prev := strings.TrimSpace(props["previous_retention_days"])
		if prev == "" || prev == "never" || prev == "0" {
			if _, err := client.DeleteRetentionPolicy(ctx, &cloudwatchlogs.DeleteRetentionPolicyInput{
				LogGroupName: aws.String(id),
			}); err != nil {
				return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
			}
			return &pb.RemediateResponse{Success: true, Status: "retention-restored-never"}, nil
		}
		days, convErr := strconv.Atoi(prev)
		if convErr != nil || days <= 0 {
			return &pb.RemediateResponse{Success: false, Error: "invalid previous_retention_days in state capsule: " + prev}, nil
		}
		if _, err := client.PutRetentionPolicy(ctx, &cloudwatchlogs.PutRetentionPolicyInput{
			LogGroupName:    aws.String(id),
			RetentionInDays: aws.Int32(int32(days)),
		}); err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{Success: true, Status: fmt.Sprintf("retention-restored-%dd", days)}, nil
	}

	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}
	prevRetention := "never"
	if desc, err := client.DescribeLogGroups(ctx, &cloudwatchlogs.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(id)}); err == nil {
		for _, lg := range desc.LogGroups {
			if aws.ToString(lg.LogGroupName) == id && lg.RetentionInDays != nil && *lg.RetentionInDays > 0 {
				prevRetention = fmt.Sprintf("%d", *lg.RetentionInDays)
				break
			}
		}
	}
	if _, err := client.PutRetentionPolicy(ctx, &cloudwatchlogs.PutRetentionPolicyInput{
		LogGroupName:    aws.String(id),
		RetentionInDays: aws.Int32(90),
	}); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	return &pb.RemediateResponse{
		Success: true,
		Status:  "retention-set-90d",
		Snapshot: map[string]string{
			"log_group":               id,
			"region":                  cfg.Region,
			"previous_retention_days": prevRetention,
			"rollback_action":         "rollback",
		},
	}, nil
}

// Validate before loading credentials or issuing any provider call. Unknown verbs
// must never fall through to a destructive default, including during preflight.
func validateRemediationAction(service, typ, action string) error {
	switch service + "/" + typ {
	case "ec2/instance":
		if action == "start" || action == "stop" || action == "terminate" || action == "delete" || isRollbackVerb(action) {
			return nil
		}
	case "ec2/volume":
		if action == "delete" || action == "shrink" || action == "migrate-gp3" || isRollbackVerb(action) {
			return nil
		}
	case "ec2/eip":
		if action == "delete" || action == "release" || isRollbackVerb(action) {
			return nil
		}
	case "rds/db-instance", "rds/instance":
		if action == "start" || action == "stop" || action == "delete" || isRollbackVerb(action) {
			return nil
		}
	case "logs/log-group":
		if action == "set-retention" || action == "delete" || action == "shrink" || isRollbackVerb(action) {
			return nil
		}
	case "iam/policy":
		if action == "delete" || isRollbackVerb(action) {
			return nil
		}
	}
	return fmt.Errorf("unsupported action %q for %s/%s", action, service, typ)
}

func remediateIAMPolicy(ctx context.Context, cfg aws.Config, accountID, id, action string, props map[string]string, dryRun bool) (*pb.RemediateResponse, error) {
	if err := validateRemediationAction("iam", "policy", action); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	client := iam.NewFromConfig(cfg)

	if isRollbackVerb(action) {
		doc := strings.TrimSpace(props["policy_document"])
		name := strings.TrimSpace(props["policy_name"])
		if name == "" {
			name = id
		}
		if doc == "" {
			return &pb.RemediateResponse{Success: false, Error: "cannot restore IAM policy: missing policy_document in state capsule"}, nil
		}
		if dryRun {
			return &pb.RemediateResponse{Success: true, Status: "rollback-create-policy-ready"}, nil
		}
		in := &iam.CreatePolicyInput{
			PolicyName:     aws.String(name),
			PolicyDocument: aws.String(doc),
		}
		if rawTags := strings.TrimSpace(props["original_tags"]); rawTags != "" {
			var tm map[string]string
			if json.Unmarshal([]byte(rawTags), &tm) == nil {
				for k, v := range tm {
					if k != "" {
						in.Tags = append(in.Tags, iamtypes.Tag{Key: aws.String(k), Value: aws.String(v)})
					}
				}
			}
		}
		if p := strings.TrimSpace(props["path"]); p != "" {
			in.Path = aws.String(p)
		}
		if d := strings.TrimSpace(props["description"]); d != "" {
			in.Description = aws.String(d)
		}
		out, err := client.CreatePolicy(ctx, in)
		if err != nil {
			return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
		}
		return &pb.RemediateResponse{
			Success:  true,
			Status:   "restored",
			Snapshot: map[string]string{"policy_arn": aws.ToString(out.Policy.Arn)},
		}, nil
	}

	policyARN := id
	if !strings.HasPrefix(policyARN, "arn:") {
		policyARN = fmt.Sprintf("arn:aws:iam::%s:policy/%s", accountID, strings.TrimPrefix(id, "/"))
	}
	out, err := client.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(policyARN)})
	if err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	pol := out.Policy
	if pol == nil {
		return &pb.RemediateResponse{Success: false, Error: "IAM policy not found"}, nil
	}
	if aws.ToInt32(pol.AttachmentCount) > 0 {
		return &pb.RemediateResponse{Success: false, Error: "IAM policy is still attached; refusing to delete"}, nil
	}
	if dryRun {
		return &pb.RemediateResponse{Success: true, Status: "ready"}, nil
	}

	// Capture default policy version document into S.A.U. State Capsule before delete.
	policyDoc := ""
	if pol.DefaultVersionId != nil {
		if verOut, vErr := client.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
			PolicyArn: aws.String(policyARN),
			VersionId: pol.DefaultVersionId,
		}); vErr == nil && verOut.PolicyVersion != nil {
			rawDoc := aws.ToString(verOut.PolicyVersion.Document)
			if unescaped, uErr := url.QueryUnescape(rawDoc); uErr == nil {
				policyDoc = unescaped
			} else {
				policyDoc = rawDoc
			}
		}
	}

	// Remove non-default versions first (AWS requires this before DeletePolicy).
	if vers, vErr := client.ListPolicyVersions(ctx, &iam.ListPolicyVersionsInput{PolicyArn: aws.String(policyARN)}); vErr == nil {
		for _, v := range vers.Versions {
			if !v.IsDefaultVersion && v.VersionId != nil {
				_, _ = client.DeletePolicyVersion(ctx, &iam.DeletePolicyVersionInput{
					PolicyArn: aws.String(policyARN),
					VersionId: v.VersionId,
				})
			}
		}
	}

	origIAMTags := ""
	if len(pol.Tags) > 0 {
		tm := make(map[string]string, len(pol.Tags))
		for _, t := range pol.Tags {
			if k := aws.ToString(t.Key); k != "" {
				tm[k] = aws.ToString(t.Value)
			}
		}
		if b, err := json.Marshal(tm); err == nil {
			origIAMTags = string(b)
		}
	}

	if _, err := client.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(policyARN)}); err != nil {
		return &pb.RemediateResponse{Success: false, Error: err.Error()}, nil
	}
	capsule := map[string]string{
		"policy_arn":      policyARN,
		"policy_name":     aws.ToString(pol.PolicyName),
		"path":            aws.ToString(pol.Path),
		"description":     aws.ToString(pol.Description),
		"policy_document": policyDoc,
		"region":          "global",
		"rollback_action": "rollback",
	}
	if origIAMTags != "" {
		capsule["original_tags"] = origIAMTags
	}
	return &pb.RemediateResponse{
		Success:  true,
		Status:   "deleted",
		Snapshot: capsule,
	}, nil
}
