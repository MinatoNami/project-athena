package helper

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	packagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$`)
)

type Packages struct {
	Run Runner
}

type packageParams struct {
	Package           string `json:"package"`
	Version           string `json:"version"`
	ReinstallPrevious bool   `json:"reinstall_previous"`
}

type packageOp struct {
	p        *Packages
	arg      packageParams
	apt      bool
	detected bool
}

type packageState struct {
	Manager string `json:"manager"`
	Version string `json:"version"`
	Held    bool   `json:"held"`
}

func (p *Packages) Prepare(_ string, raw json.RawMessage) (Operation, error) {
	var arg packageParams
	if err := decodeParams(raw, &arg, "package", "version", "reinstall_previous"); err != nil {
		return nil, err
	}
	if !packagePattern.MatchString(arg.Package) {
		return nil, refuse("package must be a plain package name")
	}
	if !versionPattern.MatchString(arg.Version) {
		return nil, refuse("version must be a plain package version")
	}
	return &packageOp{p: p, arg: arg}, nil
}

func (o *packageOp) Preflight() error {
	return o.detect()
}

func (o *packageOp) detect() error {
	if o.detected {
		return nil
	}
	switch {
	case o.p.Run.Have("dpkg-query") && o.p.Run.Have("apt-get") && o.p.Run.Have("apt-mark"):
		o.apt = true
	case o.p.Run.Have("rpm") && o.p.Run.Have("dnf"):
		o.apt = false
	default:
		return refuse("no supported package manager (apt or dnf) is installed")
	}
	o.detected = true
	return nil
}

func (o *packageOp) state() (packageState, error) {
	if err := o.detect(); err != nil {
		return packageState{}, err
	}
	if o.apt {
		out, err := o.p.Run.Run("dpkg-query", "-W", "-f=${Version}", "--", o.arg.Package)
		if err != nil {
			return packageState{}, err
		}
		holds, err := o.p.Run.Run("apt-mark", "showhold")
		if err != nil {
			return packageState{}, err
		}
		held := false
		for _, line := range strings.Split(holds, "\n") {
			if strings.TrimSpace(line) == o.arg.Package {
				held = true
			}
		}
		return packageState{Manager: "apt", Version: strings.TrimSpace(out), Held: held}, nil
	}
	out, err := o.p.Run.Run("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "--", o.arg.Package)
	if err != nil {
		return packageState{}, err
	}
	return packageState{Manager: "dnf", Version: strings.TrimSpace(out)}, nil
}

func (o *packageOp) Snapshot() (json.RawMessage, error) {
	st, err := o.state()
	if err != nil {
		return nil, refuse("%s is not installed; nothing to pin", o.arg.Package)
	}
	if st.Version == "" || !versionPattern.MatchString(st.Version) {
		return nil, refuse("%s has no readable installed version", o.arg.Package)
	}
	return mustJSON(st), nil
}

func (o *packageOp) install(version string) error {
	if o.apt {
		_, err := o.p.Run.Run("apt-get", "install", "-y", "--allow-downgrades",
			"--no-install-recommends", o.arg.Package+"="+version)
		return err
	}
	_, err := o.p.Run.Run("dnf", "-y", "install", o.arg.Package+"-"+version)
	return err
}

func (o *packageOp) Apply() error {
	if err := o.install(o.arg.Version); err != nil {
		return err
	}
	if o.apt {
		if _, err := o.p.Run.Run("apt-mark", "hold", o.arg.Package); err != nil {
			return err
		}
	}
	return nil
}

func (o *packageOp) Verify(json.RawMessage) (bool, error) {
	st, err := o.state()
	if err != nil {
		return false, err
	}
	if st.Version != o.arg.Version {
		return false, nil
	}
	return !o.apt || st.Held, nil
}

func (o *packageOp) Rollback(snapshot json.RawMessage) error {
	var before packageState
	if err := json.Unmarshal(snapshot, &before); err != nil {
		return fmt.Errorf("the package snapshot is unreadable: %w", err)
	}
	if !versionPattern.MatchString(before.Version) {
		return fmt.Errorf("the package snapshot has no usable version")
	}
	if err := o.detect(); err != nil {
		return err
	}
	if o.apt && !before.Held {
		if _, err := o.p.Run.Run("apt-mark", "unhold", o.arg.Package); err != nil {
			return err
		}
	}
	if !o.arg.ReinstallPrevious {
		return nil
	}
	if err := o.install(before.Version); err != nil {
		return err
	}
	after, err := o.state()
	if err != nil {
		return err
	}
	if after.Version != before.Version {
		return fmt.Errorf("%s is at %s, not the previous %s", o.arg.Package, after.Version, before.Version)
	}
	return nil
}
