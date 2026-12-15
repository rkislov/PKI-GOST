Name: cus-gost
Version: 0.6.1
Release: alt1
Summary: Local graphical TLS and GOST certificate authority
License: Apache-2.0
Group: System/Configuration/Other
Source0: %{name}-%{version}.tar.gz
Provides: edi-ca = %{version}-%{release}
Obsoletes: edi-ca < %{version}-%{release}
ExclusiveArch: x86_64 aarch64
Requires: libgtk+3, librsvg, icon-theme-adwaita, icon-theme-hicolor, fonts-ttf-dejavu

%description
Desktop console for certificate authorities, PKCS#10 requests, TLS certificates and CRLs.
All PKI operations run in a single local executable.

%prep
%setup -q

%build

%install
install -Dm0755 cus-gost %{buildroot}%{_bindir}/cus-gost
ln -s cus-gost %{buildroot}%{_bindir}/edi-ca
install -Dm0644 cus-gost.desktop %{buildroot}%{_datadir}/applications/cus-gost.desktop
install -Dm0644 cus-gost-48.png %{buildroot}%{_datadir}/icons/hicolor/48x48/apps/cus-gost.png
install -Dm0644 cus-gost-256.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/cus-gost.png
install -Dm0644 -t %{buildroot}%{_docdir}/%{name} *.txt
install -Dm0644 -t %{buildroot}%{_datadir}/cus-gost/public-ca public-ca/*

%files
%{_bindir}/cus-gost
%{_bindir}/edi-ca
%{_datadir}/applications/cus-gost.desktop
%{_datadir}/icons/hicolor/*/apps/cus-gost.png
%dir %{_docdir}/%{name}
%{_docdir}/%{name}/*.txt
%{_datadir}/cus-gost
