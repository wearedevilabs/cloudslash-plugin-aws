// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

// RenderDetail returns a live ViewModel and available remediation Actions for an
// AWS resource. It accepts either a raw resource ID or a full CloudSlash CRN
// (crn:devi:aws:<region>:<account>:<service>:<type>:<id>) and handles both
// legacy short resource types ("ec2", "rds", "s3", "lambda") and canonical
// "service/type" identifiers ("ec2/instance", "ec2/volume", "rds/db-instance", etc.).
func RenderDetail(ctx context.Context, client *Client, req *pb.RenderDetailRequest) (*pb.RenderDetailResponse, error) {
	if req == nil {
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{Content: &pb.ViewModel_TextView{TextView: &pb.TextView{Content: "Empty detail request"}}},
		}, nil
	}

	resID := req.ResourceId
	resType := strings.ToLower(strings.TrimSpace(req.ResourceType))
	cfg := client.Config

	// If ResourceId is a CRN, extract region, service/type, and bare AWS ID.
	if strings.HasPrefix(resID, "crn:") {
		rgn, svc, typ, _, id := parseCRN(resID)
		if id != "" {
			resID = id
		}
		if rgn != "" && rgn != "global" {
			cfg = client.GetConfigForRegion(rgn)
		}
		if resType == "" && svc != "" && typ != "" {
			resType = svc + "/" + typ
		}
	}

	switch resType {
	case "ec2", "ec2/instance":
		return renderEC2Detail(ctx, cfg, resID, resType)
	case "ec2/volume":
		return renderEBSVolumeDetail(ctx, cfg, resID)
	case "ec2/security-group":
		return renderSGDetail(ctx, cfg, resID)
	case "s3", "s3/bucket":
		return renderS3Detail(ctx, cfg, resID, resType)
	case "rds", "rds/db-instance", "rds/instance":
		return renderRDSDetail(ctx, cfg, resID, resType)
	case "lambda", "lambda/function":
		return renderLambdaDetail(ctx, cfg, resID, resType)
	default:
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{
				Content: &pb.ViewModel_TextView{
					TextView: &pb.TextView{
						Content: fmt.Sprintf("AWS Resource Detail\nType:   %s\nID:     %s\nRegion: %s", req.ResourceType, resID, cfg.Region),
					},
				},
			},
			Actions: implementedDetailActions(resType, []*pb.Action{
				{Id: "delete", Label: "Delete Resource", Description: "Delete this unused AWS resource", Dangerous: true},
				{Id: "set-retention", Label: "Set 90d Retention", Description: "Configure 90-day log retention policy", Dangerous: false},
			}),
		}, nil
	}
}

// renderEC2Detail returns live detail view for an EC2 instance.
func renderEC2Detail(ctx context.Context, cfg aws.Config, id, resourceType string) (*pb.RenderDetailResponse, error) {
	ec2Client := ec2.NewFromConfig(cfg)

	resp, err := ec2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		InstanceIds: []string{id},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to describe instance: %w", err)
	}

	if len(resp.Reservations) == 0 || len(resp.Reservations[0].Instances) == 0 {
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{
				Content: &pb.ViewModel_TextView{TextView: &pb.TextView{Content: "Instance not found"}},
			},
			Actions: []*pb.Action{},
		}, nil
	}

	inst := resp.Reservations[0].Instances[0]
	fields := []*pb.FormField{
		{Label: "Instance ID", Value: aws.ToString(inst.InstanceId), Type: "text", ReadOnly: true},
		{Label: "State", Value: string(inst.State.Name), Type: "text", ReadOnly: true},
		{Label: "Type", Value: string(inst.InstanceType), Type: "text", ReadOnly: true},
		{Label: "Region", Value: cfg.Region, Type: "text", ReadOnly: true},
	}
	if inst.LaunchTime != nil {
		fields = append(fields, &pb.FormField{Label: "Launch Time", Value: inst.LaunchTime.Format("2006-01-02 15:04:05"), Type: "text", ReadOnly: true})
	}
	if inst.PrivateIpAddress != nil {
		fields = append(fields, &pb.FormField{Label: "Private IP", Value: *inst.PrivateIpAddress, Type: "text", ReadOnly: true})
	}
	if inst.PublicIpAddress != nil {
		fields = append(fields, &pb.FormField{Label: "Public IP", Value: *inst.PublicIpAddress, Type: "text", ReadOnly: true})
	}
	if inst.VpcId != nil {
		fields = append(fields, &pb.FormField{Label: "VPC ID", Value: *inst.VpcId, Type: "text", ReadOnly: true})
	}
	if inst.SubnetId != nil {
		fields = append(fields, &pb.FormField{Label: "Subnet ID", Value: *inst.SubnetId, Type: "text", ReadOnly: true})
	}

	propsJSON, _ := json.Marshal(inst)
	fields = append(fields, &pb.FormField{Label: "Properties", Value: string(propsJSON), Type: "code", ReadOnly: true})

	actions := []*pb.Action{
		{Id: "start", Label: "Start Instance", Description: "Start a stopped instance", Dangerous: false},
		{Id: "stop", Label: "Stop Instance", Description: "Stop a running instance", Dangerous: false},
		{Id: "reboot", Label: "Reboot Instance", Description: "Reboot the instance", Dangerous: false},
		{Id: "terminate", Label: "Terminate Instance", Description: "Permanently terminate the instance (cannot be undone)", Dangerous: true},
	}

	return &pb.RenderDetailResponse{
		View:    &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
		Actions: implementedDetailActions(resourceType, actions),
	}, nil
}

func renderEBSVolumeDetail(ctx context.Context, cfg aws.Config, id string) (*pb.RenderDetailResponse, error) {
	ec2Client := ec2.NewFromConfig(cfg)
	resp, err := ec2Client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
	if err != nil {
		return nil, fmt.Errorf("describe volume: %w", err)
	}
	if len(resp.Volumes) == 0 {
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{Content: &pb.ViewModel_TextView{TextView: &pb.TextView{Content: "Volume not found"}}},
		}, nil
	}
	v := resp.Volumes[0]
	fields := []*pb.FormField{
		{Label: "Volume ID", Value: aws.ToString(v.VolumeId), Type: "text", ReadOnly: true},
		{Label: "State", Value: string(v.State), Type: "text", ReadOnly: true},
		{Label: "Type", Value: string(v.VolumeType), Type: "text", ReadOnly: true},
		{Label: "Size (GiB)", Value: fmt.Sprintf("%d", aws.ToInt32(v.Size)), Type: "number", ReadOnly: true},
		{Label: "Encrypted", Value: fmt.Sprintf("%v", aws.ToBool(v.Encrypted)), Type: "boolean", ReadOnly: true},
		{Label: "AZ", Value: aws.ToString(v.AvailabilityZone), Type: "text", ReadOnly: true},
	}
	actions := []*pb.Action{
		{Id: "shrink", Label: "Migrate gp2 -> gp3", Description: "Online zero-downtime migration from gp2 to gp3 (~20% savings)", Dangerous: false},
		{Id: "delete", Label: "Snapshot & Delete Volume", Description: "Creates safety snapshot, waits for completion, then deletes unattached volume", Dangerous: true},
	}
	return &pb.RenderDetailResponse{
		View:    &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
		Actions: implementedDetailActions("ec2/volume", actions),
	}, nil
}

func renderSGDetail(ctx context.Context, cfg aws.Config, id string) (*pb.RenderDetailResponse, error) {
	ec2Client := ec2.NewFromConfig(cfg)
	resp, err := ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{GroupIds: []string{id}})
	if err != nil {
		return nil, fmt.Errorf("describe security group: %w", err)
	}
	if len(resp.SecurityGroups) == 0 {
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{Content: &pb.ViewModel_TextView{TextView: &pb.TextView{Content: "Security Group not found"}}},
		}, nil
	}
	sg := resp.SecurityGroups[0]
	fields := []*pb.FormField{
		{Label: "Group ID", Value: aws.ToString(sg.GroupId), Type: "text", ReadOnly: true},
		{Label: "Name", Value: aws.ToString(sg.GroupName), Type: "text", ReadOnly: true},
		{Label: "VPC ID", Value: aws.ToString(sg.VpcId), Type: "text", ReadOnly: true},
		{Label: "Ingress Rules", Value: fmt.Sprintf("%d", len(sg.IpPermissions)), Type: "number", ReadOnly: true},
		{Label: "Egress Rules", Value: fmt.Sprintf("%d", len(sg.IpPermissionsEgress)), Type: "number", ReadOnly: true},
	}
	return &pb.RenderDetailResponse{
		View: &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
	}, nil
}

// renderS3Detail returns live detail view for an S3 bucket.
func renderS3Detail(ctx context.Context, cfg aws.Config, id, resourceType string) (*pb.RenderDetailResponse, error) {
	s3Client := s3.NewFromConfig(cfg)

	locResp, err := s3Client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(id)})
	if err != nil {
		return nil, fmt.Errorf("failed to get bucket location: %w", err)
	}

	verResp, _ := s3Client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(id)})
	versioningStatus := "Disabled"
	if verResp != nil && verResp.Status != "" {
		versioningStatus = string(verResp.Status)
	}

	encResp, err := s3Client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(id)})
	encryptionStatus := "Not configured"
	if err == nil && encResp != nil && encResp.ServerSideEncryptionConfiguration != nil && len(encResp.ServerSideEncryptionConfiguration.Rules) > 0 {
		encryptionStatus = "Enabled"
	}

	region := "us-east-1"
	if locResp.LocationConstraint != "" {
		region = string(locResp.LocationConstraint)
	}

	fields := []*pb.FormField{
		{Label: "Bucket Name", Value: id, Type: "text", ReadOnly: true},
		{Label: "Region", Value: region, Type: "text", ReadOnly: true},
		{Label: "Versioning", Value: versioningStatus, Type: "text", ReadOnly: true},
		{Label: "Encryption", Value: encryptionStatus, Type: "text", ReadOnly: true},
	}

	actions := []*pb.Action{
		{Id: "delete", Label: "Delete Bucket", Description: "Permanently delete the bucket and all its contents", Dangerous: true},
		{Id: "enable-versioning", Label: "Enable Versioning", Description: "Enable versioning for the bucket", Dangerous: false},
		{Id: "disable-versioning", Label: "Disable Versioning", Description: "Disable versioning for the bucket", Dangerous: false},
	}

	return &pb.RenderDetailResponse{
		View:    &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
		Actions: implementedDetailActions(resourceType, actions),
	}, nil
}

// renderRDSDetail returns live detail view for an RDS DB instance.
func renderRDSDetail(ctx context.Context, cfg aws.Config, id, resourceType string) (*pb.RenderDetailResponse, error) {
	rdsClient := rds.NewFromConfig(cfg)
	out, err := rdsClient.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{
		DBInstanceIdentifier: aws.String(id),
	})
	if err != nil {
		return nil, fmt.Errorf("describe rds instance: %w", err)
	}
	if len(out.DBInstances) == 0 {
		return &pb.RenderDetailResponse{
			View: &pb.ViewModel{Content: &pb.ViewModel_TextView{TextView: &pb.TextView{Content: "RDS instance not found"}}},
		}, nil
	}
	db := out.DBInstances[0]
	fields := []*pb.FormField{
		{Label: "DB Instance Identifier", Value: aws.ToString(db.DBInstanceIdentifier), Type: "text", ReadOnly: true},
		{Label: "Engine", Value: fmt.Sprintf("%s %s", aws.ToString(db.Engine), aws.ToString(db.EngineVersion)), Type: "text", ReadOnly: true},
		{Label: "Instance Class", Value: aws.ToString(db.DBInstanceClass), Type: "text", ReadOnly: true},
		{Label: "Status", Value: aws.ToString(db.DBInstanceStatus), Type: "text", ReadOnly: true},
		{Label: "Multi-AZ", Value: fmt.Sprintf("%v", aws.ToBool(db.MultiAZ)), Type: "boolean", ReadOnly: true},
		{Label: "Publicly Accessible", Value: fmt.Sprintf("%v", aws.ToBool(db.PubliclyAccessible)), Type: "boolean", ReadOnly: true},
		{Label: "Encrypted", Value: fmt.Sprintf("%v", aws.ToBool(db.StorageEncrypted)), Type: "boolean", ReadOnly: true},
	}

	actions := []*pb.Action{
		{Id: "stop", Label: "Stop DB Instance", Description: "Stop the database instance", Dangerous: false},
		{Id: "start", Label: "Start DB Instance", Description: "Start a stopped database instance", Dangerous: false},
		{Id: "reboot", Label: "Reboot DB Instance", Description: "Reboot the database instance", Dangerous: false},
		{Id: "delete", Label: "Delete DB Instance", Description: "Delete the database instance with final snapshot", Dangerous: true},
	}

	return &pb.RenderDetailResponse{
		View:    &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
		Actions: implementedDetailActions(resourceType, actions),
	}, nil
}

// renderLambdaDetail returns live detail view for a Lambda function.
func renderLambdaDetail(ctx context.Context, cfg aws.Config, id, resourceType string) (*pb.RenderDetailResponse, error) {
	lamClient := lambda.NewFromConfig(cfg)
	fn, err := lamClient.GetFunctionConfiguration(ctx, &lambda.GetFunctionConfigurationInput{
		FunctionName: aws.String(id),
	})
	if err != nil {
		return nil, fmt.Errorf("get lambda configuration: %w", err)
	}
	fields := []*pb.FormField{
		{Label: "Function Name", Value: aws.ToString(fn.FunctionName), Type: "text", ReadOnly: true},
		{Label: "Runtime", Value: string(fn.Runtime), Type: "text", ReadOnly: true},
		{Label: "Memory (MB)", Value: fmt.Sprintf("%d", aws.ToInt32(fn.MemorySize)), Type: "number", ReadOnly: true},
		{Label: "Timeout (s)", Value: fmt.Sprintf("%d", aws.ToInt32(fn.Timeout)), Type: "number", ReadOnly: true},
		{Label: "State", Value: string(fn.State), Type: "text", ReadOnly: true},
		{Label: "Last Modified", Value: aws.ToString(fn.LastModified), Type: "text", ReadOnly: true},
	}

	actions := []*pb.Action{
		{Id: "invoke", Label: "Invoke Function", Description: "Invoke the Lambda function", Dangerous: false},
		{Id: "delete", Label: "Delete Function", Description: "Permanently delete the Lambda function", Dangerous: true},
	}

	return &pb.RenderDetailResponse{
		View:    &pb.ViewModel{Content: &pb.ViewModel_FormView{FormView: &pb.FormView{Fields: fields}}},
		Actions: implementedDetailActions(resourceType, actions),
	}, nil
}

// Detail menus only advertise operations registered by this plugin's remediator.
func implementedDetailActions(resourceType string, actions []*pb.Action) []*pb.Action {
	var out []*pb.Action
	rt := strings.ToLower(strings.TrimSpace(resourceType))
	for _, action := range actions {
		if action == nil {
			continue
		}
		switch rt {
		case "ec2", "ec2/instance":
			if validateRemediationAction("ec2", "instance", action.Id) == nil {
				out = append(out, action)
			}
		case "ec2/volume":
			if validateRemediationAction("ec2", "volume", action.Id) == nil {
				out = append(out, action)
			}
		case "ec2/eip":
			if validateRemediationAction("ec2", "eip", action.Id) == nil {
				out = append(out, action)
			}
		case "rds", "rds/db-instance", "rds/instance":
			if validateRemediationAction("rds", "db-instance", action.Id) == nil {
				out = append(out, action)
			}
		case "logs/log-group":
			if validateRemediationAction("logs", "log-group", action.Id) == nil {
				out = append(out, action)
			}
		}
	}
	return out
}
