package scanner

import (
	"fmt"

	"snablr/internal/rules"
	"snablr/internal/wiminspect"
)

// DeploymentImageRuleID reports a Windows deployment image (an MDT or WDS
// boot image, a WIM in a RemoteInstall or deployment share, a captured image)
// that was not opened: too large for the configured limits, WIM inspection
// turned off (stealth), or the inspection failed. The image may hold
// Bootstrap.ini or unattend files with deployment credentials, so it is
// listed for review instead of disappearing from the results.
const DeploymentImageRuleID = "wim.deployment_image_not_inspected"

var deploymentImageRule = rules.Rule{
	ID:          DeploymentImageRuleID,
	Name:        "Deployment Image Not Inspected",
	Description: "A Windows deployment image (MDT/WDS boot image or captured image) was found but not opened.",
	Type:        rules.RuleTypeFilename,
	Severity:    rules.SeverityMedium,
	Confidence:  rules.ConfidenceMedium,
	Category:    "credentials",
	Tags:        []string{"wim", "deployment", "mdt", "wds", "boot-media", tagTriageReview},
	Explanation: "MDT boot images carry Bootstrap.ini with the account that connects to the deployment share, and deployment and captured images can hold unattend files with local or domain passwords. This image was not opened, so its contents are unknown.",
	Remediation: "Open the image offline (for example with wimlib-imagex or DISM) and check Deploy\\Control\\Bootstrap.ini and unattend files; restrict read access to deployment shares and rotate deployment accounts found in them.",
}

// uninspectedWIMEvaluation is the metadata-only evaluation of a WIM that is
// not opened, with a review finding when it is a deployment image.
func (e *Engine) uninspectedWIMEvaluation(meta FileMetadata, reason string) Evaluation {
	evaluation := e.evaluateStandardWith(meta, nil, false, deploymentImageFindings(meta, reason))
	evaluation.Skipped = true
	evaluation.SkipReason = reason
	evaluation.NeedContent = false
	return evaluation
}

// failedWIMFindings are the findings for a WIM whose inspection failed:
// none for an ordinary image (as before), the metadata-only findings with the
// review finding for a deployment image.
func (e *Engine) failedWIMFindings(meta FileMetadata, reason string) []Finding {
	if !wiminspect.IsDeploymentImage(meta.Share, meta.FilePath) {
		return nil
	}
	return e.uninspectedWIMEvaluation(meta, reason).Findings
}

func deploymentImageFindings(meta FileMetadata, reason string) []Finding {
	if !wiminspect.IsDeploymentImage(meta.Share, meta.FilePath) {
		return nil
	}
	kind := "deployment image"
	if wiminspect.IsBootImage(meta.Share, meta.FilePath) {
		kind = "deployment boot image"
	}
	context := fmt.Sprintf("%s not opened: %s", kind, reason)
	return []Finding{newFinding(deploymentImageRule, meta, findingEvidence{
		SignalType:      "filename",
		Match:           meta.Name,
		Context:         context,
		ContextRedacted: context,
	})}
}
