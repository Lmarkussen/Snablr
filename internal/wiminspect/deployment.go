package wiminspect

import (
	"strings"
)

// Windows deployment images.
//
// MDT bakes Bootstrap.ini, with the account that connects to the deployment
// share, into its LiteTouch boot images, and WDS hands those images out from
// its RemoteInstall share. Images captured into a deployment share or a WDS
// image group can hold unattend files and hives. Real boot images are
// 300-600 MB and captured images several GB, well above the automatic WIM
// limit, so deployment images that are not read whole are read in place
// (InspectReaderAt). One that cannot be opened at all is still reported for
// review instead of disappearing from the results.

// IsBootImage reports whether a WIM is a Windows deployment boot image: an
// MDT LiteTouch image anywhere, or a WIM under a Boot folder of a WDS
// RemoteInstall share or an MDT deployment share. Windows installation media
// (sources\boot.wim on a software share) is not a deployment boot image.
func IsBootImage(share, filePath string) bool {
	segments := pathSegments(filePath)
	if len(segments) == 0 || !strings.HasSuffix(segments[len(segments)-1], ".wim") {
		return false
	}
	if strings.HasPrefix(segments[len(segments)-1], "litetouchpe") {
		return true
	}
	if !inDeploymentLocation(share, segments) {
		return false
	}
	for _, segment := range segments[:len(segments)-1] {
		if segment == "boot" {
			return true
		}
	}
	return false
}

// IsDeploymentImage reports whether a WIM belongs to a Windows deployment
// system: a boot image, any WIM in a WDS RemoteInstall share or an MDT
// deployment share, or an image in an MDT Captures folder.
func IsDeploymentImage(share, filePath string) bool {
	if IsBootImage(share, filePath) {
		return true
	}
	segments := pathSegments(filePath)
	if len(segments) == 0 || !strings.HasSuffix(segments[len(segments)-1], ".wim") {
		return false
	}
	if inDeploymentLocation(share, segments) {
		return true
	}
	for _, segment := range segments[:len(segments)-1] {
		if segment == "captures" {
			return true
		}
	}
	return false
}

func inDeploymentLocation(share string, segments []string) bool {
	if isDeploymentFolder(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(share)), "$")) {
		return true
	}
	for _, segment := range segments[:len(segments)-1] {
		if isDeploymentFolder(strings.TrimSuffix(segment, "$")) {
			return true
		}
	}
	return false
}

func isDeploymentFolder(name string) bool {
	return name == "remoteinstall" || name == "reminst" || strings.HasPrefix(name, "deploymentshare")
}

func pathSegments(filePath string) []string {
	clean := strings.ToLower(strings.ReplaceAll(filePath, `\`, "/"))
	var segments []string
	for _, segment := range strings.Split(clean, "/") {
		if segment = strings.TrimSpace(segment); segment != "" && segment != "." {
			segments = append(segments, segment)
		}
	}
	return segments
}
