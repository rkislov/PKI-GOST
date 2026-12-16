Name: cus-gost-server
Version: 0.7.2
Release: alt1
Summary: Headless CUS-GOST issuing CA
License: Apache-2.0
Group: System/Configuration/Other
Source0: cus-gost-headless-%{version}.tar.gz
ExclusiveArch: aarch64 x86_64
BuildRequires: rpm-macros-systemd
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
    install -Dm0644 "$service.service" "%{buildroot}%{_unitdir}/$service.service"
    install -Dm0644 "$service.sysusers" "%{buildroot}%{_sysusersdir}/$service.conf"
done
install -Dm0644 -t %{buildroot}%{_unitdir} cus-gost-rng.timer cus-gost-rng.service
install -Dm0644 cus-gost-agent.timer %{buildroot}%{_unitdir}/cus-gost-agent.timer
install -Dm0644 -t %{buildroot}%{_docdir}/cus-gost-server server*.example.json rng.example.conf protocols.md acme-client.md go-jose.txt go-crypto.txt keycloak-realm.example.json directory.md domain-logon.md directory.example.conf ldap-dependencies.txt nginx.example.conf oauth2-proxy.example.cfg deployment.md operator.md LICENSE NOTICE go-gostcrypto.txt go-runtime.txt
install -Dm0644 -t %{buildroot}%{_docdir}/cus-gost-agent agent.example.json linux-agent.md LICENSE NOTICE go-gostcrypto.txt go-runtime.txt
install -Dm0644 -t %{buildroot}%{_datadir}/cus-gost-server/public-ca public-ca/*

%files
%{_bindir}/cus-gost-server
%{_unitdir}/cus-gost-server.service
%{_unitdir}/cus-gost-rng.service
%{_unitdir}/cus-gost-rng.timer
%{_sysusersdir}/cus-gost-server.conf
%{_docdir}/cus-gost-server
%{_datadir}/cus-gost-server

%files -n cus-gost-agent
%{_bindir}/cus-gost-agent
%{_unitdir}/cus-gost-agent.service
%{_unitdir}/cus-gost-agent.timer
%{_sysusersdir}/cus-gost-agent.conf
%{_docdir}/cus-gost-agent
