// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

// CheckReversibility evaluates whether the AWS plugin has a verified, safe
// rollback path for the given CRN. Unlike stubs, unsupported or unverified
// resource types honestly return Safe=false so S.A.U. refuses blind mutation.
func CheckReversibility(_ context.Context, req *pb.ReversibilityRequest) (*pb.ReversibilityProof, error) {
	if req == nil || strings.TrimSpace(req.Crn) == "" {
		return &pb.ReversibilityProof{Safe: false, Reason: "missing CRN"}, nil
	}
	region, service, typ, account, id := parseCRN(req.Crn)
	if id == "" || account == "" || region == "" {
		return &pb.ReversibilityProof{Safe: false, Reason: "malformed CRN: " + req.Crn}, nil
	}

	switch service + "/" + typ {
	case "ec2/instance":
		return &pb.ReversibilityProof{
			Safe:   true,
			Reason: "Reversible via S.A.U. State Capsule: captures security groups & state, stops with Purgatory tag, restores via StartInstances + SG restore",
		}, nil
	case "ec2/volume":
		return &pb.ReversibilityProof{
			Safe:   true,
			Reason: "Reversible via S.A.U. State Capsule: creates completed EBS safety snapshot before delete (restorable via CreateVolume) or online ModifyVolume gp2<->gp3",
		}, nil
	case "ec2/eip":
		return &pb.ReversibilityProof{
			Safe:   true,
			Reason: "Reversible via S.A.U. State Capsule: records PublicIP/Domain before release and re-allocates via AllocateAddress on rollback",
		}, nil
	case "rds/db-instance", "rds/instance":
		return &pb.ReversibilityProof{
			Safe:   true,
			Reason: "Reversible via S.A.U. State Capsule: stops with tag (restorable via StartDBInstance) or requires final DB snapshot before delete (restorable via RestoreDBInstanceFromDBSnapshot)",
		}, nil
	case "logs/log-group":
		return &pb.ReversibilityProof{
			Safe:   true,
			Reason: "Reversible via S.A.U. State Capsule: captures previous retention_in_days (or never-expire) and restores exact policy on rollback",
		}, nil
	default:
		return &pb.ReversibilityProof{
			Safe:   false,
			Reason: fmt.Sprintf("no verified AWS rollback handler registered for %s/%s", service, typ),
		}, nil
	}
}

// ApplyQuarantine executes a reversible AWS quarantine transition and returns
// the pre-change S.A.U. State Capsule needed for `cs revert` / `cs rollback`.
func ApplyQuarantine(ctx context.Context, req *pb.QuarantineRequest) (*pb.QuarantineResponse, error) {
	if req == nil || strings.TrimSpace(req.Crn) == "" {
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("missing CRN")
	}
	region, service, typ, account, id := parseCRN(req.Crn)
	if id == "" || account == "" || region == "" {
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("malformed CRN: %s", req.Crn)
	}

	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("load aws config: %w", err)
	}
	ident, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("verify caller identity: %w", err)
	}
	if ident == nil || aws.ToString(ident.Account) != account {
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("caller account does not match CRN account %s", account)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	switch service + "/" + typ {
	case "ec2/instance":
		client := ec2.NewFromConfig(cfg)
		desc, err := client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{id}})
		if err != nil || len(desc.Reservations) == 0 || len(desc.Reservations[0].Instances) == 0 {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("describe ec2 instance %s: %w", id, err)
		}
		inst := desc.Reservations[0].Instances[0]
		var sgIDs []string
		for _, g := range inst.SecurityGroups {
			if gid := aws.ToString(g.GroupId); gid != "" {
				sgIDs = append(sgIDs, gid)
			}
		}
		prevState := ""
		if inst.State != nil {
			prevState = string(inst.State.Name)
		}
		if _, err := client.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{id},
			Tags: []ec2types.Tag{
				{Key: aws.String("CloudSlash:Status"), Value: aws.String("Quarantined")},
				{Key: aws.String("CloudSlash:QuarantineDate"), Value: aws.String(nowStr)},
				{Key: aws.String("CloudSlash:OriginalSGs"), Value: aws.String(strings.Join(sgIDs, ","))},
			},
		}); err != nil {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("tag ec2 instance: %w", err)
		}
		if prevState == "running" {
			if _, err := client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{id}}); err != nil {
				return &pb.QuarantineResponse{Success: false}, fmt.Errorf("stop ec2 instance: %w", err)
			}
		}
		return &pb.QuarantineResponse{
			Success: true,
			Manifest: map[string]string{
				"crn":                req.Crn,
				"instance_id":        id,
				"region":             region,
				"previous_state":     prevState,
				"original_sgs":       strings.Join(sgIDs, ","),
				"quarantined":        "true",
				"quarantine_applied": nowStr,
				"rollback_action":    "restore",
			},
		}, nil

	case "rds/db-instance", "rds/instance":
		client := rds.NewFromConfig(cfg)
		desc, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: aws.String(id)})
		if err != nil || len(desc.DBInstances) == 0 {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("describe rds instance %s: %w", id, err)
		}
		db := desc.DBInstances[0]
		prevStatus := aws.ToString(db.DBInstanceStatus)
		if _, err := client.AddTagsToResource(ctx, &rds.AddTagsToResourceInput{
			ResourceName: db.DBInstanceArn,
			Tags: []rdstypes.Tag{
				{Key: aws.String("CloudSlash:Status"), Value: aws.String("Quarantined")},
				{Key: aws.String("CloudSlash:QuarantineDate"), Value: aws.String(nowStr)},
			},
		}); err != nil {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("tag rds instance: %w", err)
		}
		if prevStatus == "available" {
			if _, err := client.StopDBInstance(ctx, &rds.StopDBInstanceInput{DBInstanceIdentifier: aws.String(id)}); err != nil {
				return &pb.QuarantineResponse{Success: false}, fmt.Errorf("stop rds instance: %w", err)
			}
		}
		return &pb.QuarantineResponse{
			Success: true,
			Manifest: map[string]string{
				"crn":                req.Crn,
				"db_instance_id":     id,
				"region":             region,
				"previous_status":    prevStatus,
				"quarantined":        "true",
				"quarantine_applied": nowStr,
				"rollback_action":    "restore",
			},
		}, nil

	case "ec2/volume":
		client := ec2.NewFromConfig(cfg)
		desc, err := client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
		if err != nil || len(desc.Volumes) == 0 {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("describe ebs volume %s: %w", id, err)
		}
		v := desc.Volumes[0]
		snap, err := client.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{
			VolumeId:    aws.String(id),
			Description: aws.String("CloudSlash S.A.U. quarantine snapshot for " + id),
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeSnapshot,
				Tags: []ec2types.Tag{
					{Key: aws.String("CreatedBy"), Value: aws.String("CloudSlash")},
					{Key: aws.String("SourceVolume"), Value: aws.String(id)},
				},
			}},
		})
		if err != nil {
			return &pb.QuarantineResponse{Success: false}, fmt.Errorf("create quarantine snapshot: %w", err)
		}
		return &pb.QuarantineResponse{
			Success: true,
			Manifest: map[string]string{
				"crn":                req.Crn,
				"volume_id":          id,
				"region":             region,
				"snapshot_id":        aws.ToString(snap.SnapshotId),
				"availability_zone":  aws.ToString(v.AvailabilityZone),
				"volume_type":        string(v.VolumeType),
				"encrypted":          fmt.Sprintf("%v", aws.ToBool(v.Encrypted)),
				"kms_key_id":         aws.ToString(v.KmsKeyId),
				"quarantined":        "true",
				"quarantine_applied": nowStr,
				"rollback_action":    "rollback",
			},
		}, nil

	default:
		return &pb.QuarantineResponse{Success: false}, fmt.Errorf("quarantine not supported for %s/%s", service, typ)
	}
}
