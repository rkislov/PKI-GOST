Name: cus-gost-server
Version: 0.5.0
Release: alt1
Summary: Headless CUS-GOST issuing CA
License: Apache-2.0
Group: System/Configuration/Other
Source0: cus-gost-headless-%{version}.tar.gz
ExclusiveArch: aarch64 x86_64
Requires: systemd

%description
Native headless issuing CA with a web interface and enrolment API.

%package -n cus-gost-agent
Summary: CUS-GOST CRL sync and enrolment agent
Group: System/Configuration/Other
Requires: systemd

%description -n cus-gost-agent
Small native client for revocation list verification, automatic CSR registration and certificate retrieval.

%prep
%setup -q -n cus-gost-headless-%{version}

%build

%install
install -Dm0755 cus-gost-server %{buildroot}%{_bindir}/cus-gost-server
install -Dm0755 cus-gost-agent %{buildroot}%{_bindir}/cus-gost-agent
for service in cus-gost-server cus-gost-agent; do
    install -Dm0644 "$service.service" "%{buildroot}%{_prefix}/lib/systemd/system/$service.service"
    install -Dm0644 "$service.sysusers" "%{buildroot}%{_prefix}/lib/sysusers.d/$service.conf"
done
install -Dm0644 cus-gost-agent.timer %{buildroot}%{_prefix}/lib/systemd/system/cus-gost-agent.timer
install -Dm0644 -t %{buildroot}%{_docdir}/cus-gost-server server.example.json nginx.example.conf oauth2-proxy.example.cfg deployment.md operator.md LICENSE NOTICE go-gostcrypto.txt go-runtime.txt
install -Dm0644 -t %{buildroot}%{_docdir}/cus-gost-agent agent.example.json linux-agent.md LICENSE NOTICE go-gostcrypto.txt go-runtime.txt

%files
%{_bindir}/cus-gost-server
%{_prefix}/lib/systemd/system/cus-gost-server.service
%{_prefix}/lib/sysusers.d/cus-gost-server.conf
%{_docdir}/cus-gost-server

%files -n cus-gost-agent
%{_bindir}/cus-gost-agent
%{_prefix}/lib/systemd/system/cus-gost-agent.service
%{_prefix}/lib/systemd/system/cus-gost-agent.timer
%{_prefix}/lib/sysusers.d/cus-gost-agent.conf
%{_docdir}/cus-gost-agent
