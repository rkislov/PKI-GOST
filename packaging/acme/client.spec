Name: cus-gost-acme
Version: 0.7.2~dev
Release: %{acme_release}
Summary: Standalone ACME v2 client for PKI-GOST
License: Apache-2.0
Group: System/Configuration/Other
ExclusiveArch: aarch64 x86_64
AutoReqProv: no

%description
ACME enrolment, renewal and revocation for TLS server certificates.

%install
install -d %{buildroot}%{_unitdir}
cp -a %{acme_payload}/usr %{buildroot}/
install -m0644 %{acme_payload}/units/cus-gost-acme.service %{buildroot}%{_unitdir}/cus-gost-acme.service
install -m0644 %{acme_payload}/units/cus-gost-acme.timer %{buildroot}%{_unitdir}/cus-gost-acme.timer

%files
/usr/bin/cus-gost-acme
/usr/share/doc/cus-gost-acme
%{_unitdir}/cus-gost-acme.service
%{_unitdir}/cus-gost-acme.timer
