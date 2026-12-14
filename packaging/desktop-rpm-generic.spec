%global debug_package %{nil}
%global __os_install_post %{nil}
Name: cus-gost
Version: 0.5.0
Release: 1.%{desktop_dist}
Summary: CUS-GOST desktop certificate management
License: Apache-2.0
URL: https://github.com/rkislov/PKI-GOST
ExclusiveArch: x86_64
Requires: glibc >= 2.25
Requires: gtk3 >= 3.24
Requires: librsvg2
Requires: hicolor-icon-theme
Requires: adwaita-icon-theme
Requires: dejavu-sans-fonts
AutoReqProv: no

%description
Native CUS-GOST desktop console for issuing and managing TLS and GOST certificates, certificate requests and CRLs.

%install
install -d %{buildroot}
cp -a %{desktop_payload}/usr %{buildroot}/

%files
%{_bindir}/cus-gost
%{_datadir}/applications/cus-gost.desktop
%{_datadir}/icons/hicolor/48x48/apps/cus-gost.png
%{_datadir}/icons/hicolor/256x256/apps/cus-gost.png
%{_datadir}/doc/cus-gost
%{_datadir}/cus-gost
