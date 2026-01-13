package main

import (
	"os"
	"strings"

	"github.com/opencontainers/selinux/go-selinux"
)

func hasSELinux() bool {
	return selinux.EnforceMode() == selinux.Enforcing
}

func hasAppArmor() bool {
	data, err := os.ReadFile("/sys/module/apparmor/parameters/enabled")
	if err != nil {
		return false
	}
	return string(data) == "Y\n"
}

func hasGRSecurity() bool {
	_, err := os.Stat("/proc/sys/kernel/grsecurity")
	return err == nil
}

func hasLKRG() bool {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "lkrg")
}

func checkSecurity() CheckResult {
	switch {
	case hasSELinux():
		return CheckResult{
			Name:    "Nodes have SELinux, GRsecurity, AppArmor,  or LKRG enabled",
			Status:  "PASS",
			Details: "SELinux enforcing",
		}

	case hasAppArmor():
		return CheckResult{
			Name:    "Nodes have SELinux, GRsecurity, AppArmor,  or LKRG enabled",
			Status:  "PASS",
			Details: "AppArmor enabled",
		}

	case hasGRSecurity():
		return CheckResult{
			Name:    "Nodes have SELinux, GRsecurity, AppArmor,  or LKRG enabled",
			Status:  "PASS",
			Details: "GRSecurity detected",
		}

	case hasLKRG():
		return CheckResult{
			Name:    "Nodes have SELinux, GRsecurity, AppArmor,  or LKRG enabled",
			Status:  "PASS",
			Details: "LKRG module loaded",
		}

	default:
		return CheckResult{
			Name:    "Nodes have SELinux, GRsecurity, AppArmor,  or LKRG enabled",
			Status:  "FAIL",
			Details: "No SELinux, AppArmor, GRSEC, or LKRG detected",
		}
	}
}
