# Samba AD и FreeIPA в веб-версии ЦУС-ГОСТ

Один сервер обслуживает один выпускающий УЦ и обращается к одному каталогу. Для ISSUE-A и ISSUE-B повторите настройку с разными именами публикации. Корневой УЦ остаётся отключённым. Общая схема и настройка nginx описаны в [инструкции развёртывания](deployment.md). Функции этой ветки появились после выпуска 0.5.0.

## Сначала проверьте каталог без записи

1. Создайте отдельные группы заявителей и операторов. Включите пользователей напрямую. Для Samba используется `sAMAccountName`, для FreeIPA — `uid`. Роли определяются по полным DN из `memberOf`. Сервер не обходит вложенные группы самостоятельно.
2. Создайте служебную учётную запись с доступом на чтение RootDSE, объектов публикации, групп и пользователей. Для Samba нужны `objectGUID`, `userAccountControl`, `memberOf`, для FreeIPA — `ipaUniqueID`, `nsAccountLock`, `memberOf`. Проверьте видимость признака блокировки на отключённой учётной записи. Не используйте администратора домена или Directory Manager в службе.
3. Выберите `server-samba.example.json` или `server-freeipa.example.json` из каталога документации RPM или [packaging/headless](../packaging/headless). Перенесите секцию `directory` и DN групп в свой `/etc/cus-gost-server/server.json`. Сохраните собственные профили, адрес, путь к CRL корня и список машин. В примерах поле `publication_id` пустое, поэтому включено только чтение.
4. Укажите в `url` адрес LDAPS с именем из SAN контроллера, в `ca_file` — путь к проверенной цепочке доверия TLS в PEM. Приложение проверяет имя и цепочку, минимальная версия TLS 1.2. В `bind_file` поместите JSON с полями `user` (UPN Samba или полный DN FreeIPA) и `password`. Для ldap-bind.json используйте обычный файл с владельцем cus-gost-server и правами 0600, для server.json — root:cus-gost-server и 0640. Не передавайте пароль в командной строке. Пользователю nginx нужен доступ только к сокету, исключите чтение файла привязки через общую группу.
5. Проверьте, что процесс службы может читать конфигурацию. Откройте исходящий доступ к DNS и TCP 636 контроллера. Добавьте systemd drop-in из `directory.example.conf`. Базовый юнит разрешает только Unix-сокеты.

```sh
sudo install -Dm0644 /usr/share/doc/cus-gost-server/directory.example.conf \
  /etc/systemd/system/cus-gost-server.service.d/directory.conf
sudo systemctl daemon-reload
sudo -u cus-gost-server cus-gost-server directory-inspect --config /etc/cus-gost-server/server.json
```

Команда выполняет LDAP-поиск и возвращает JSON с полями DN, Classes и Exists. Значение false может означать отсутствие прав. Команде не требуются ключ и запущенный сервер. Оператор получает тот же список по ссылке **Структура каталога**.

## Вход через домен

Аутентификация остаётся у корпоративного OIDC-провайдера и OAuth2 Proxy. Используйте изолированный realm с доверенной федерацией каталога. Значение `preferred_username` должно однозначно задаваться каталогом и совпадать с коротким логином. Отключите саморегистрацию и редактирование этого поля. Исключите пересечение с локальными учётными записями и завершайте старые сессии перед повторным назначением логина.

### Keycloak и OAuth2 Proxy

1. Создайте отдельный realm для каждого каталога с пересекающимися логинами. В **User federation → LDAP** укажите проверенный адрес LDAPS, Bind DN служебного пользователя и его секрет. Установите Edit mode = READ_ONLY, Import users = On, Sync registrations = Off, Cache policy = NO_CACHE и Search scope = Subtree. Для LDAPS отключите StartTLS. В контейнере Keycloak смонтируйте корни LDAP в [conf/truststores](https://www.keycloak.org/server/keycloak-truststore) только для чтения. Проверьте соединение и аутентификацию.
2. Заполните атрибуты по таблице ниже. Сопоставьте mail с email. Укажите правильный почтовый домен в OAuth2 Proxy. Используйте Trust Email только при подтверждённых адресах, которыми управляет администратор каталога. Иначе настройте подтверждение почты.
3. Создайте конфиденциальный OpenID Connect клиент для каждого узла. Включите Standard Flow и PKCE с S256. Отключите Direct Access Grants и Implicit Flow. Зарегистрируйте точный URL возврата вида `https://issue-a.pki.example.org/oauth2/callback` и точный Web origin. Сверьте claim `preferred_username` со значением из каталога.
4. В `oauth2-proxy.example.cfg` задайте issuer URL соответствующего realm, client ID, redirect URL и email_domains. Для режима с прямой проверкой LDAP используйте `scope = "openid profile email"`. Область groups не нужна. Задайте секреты по [инструкции развёртывания](deployment.md). Если Keycloak использует частный УЦ, передайте OAuth2 Proxy его проверенный PEM через `--provider-ca-file`.
5. Для nginx сохраните буферы ответа из примера, включая `proxy_buffer_size 16k`. На возврате от Keycloak заголовки с cookie могут превышать размер страницы памяти. Внешний HTTPS origin должен совпадать с `server.json` вплоть до порта. Не переопределяйте установленную приложением политику `Referrer-Policy: same-origin`. При `no-referrer` браузер может отправить [Origin: null](https://fetch.spec.whatwg.org/#append-a-request-origin-header), и ЦУС отклонит POST.

| Поле федерации | Samba AD | FreeIPA |
| --- | --- | --- |
| Vendor | Active Directory | Red Hat Directory Server (rhds) |
| Users DN в тесте | CN=Users,DC=pki,DC=test | cn=users,cn=accounts,dc=idm,dc=test |
| Username LDAP attribute | sAMAccountName | uid |
| RDN LDAP attribute | cn | uid |
| UUID LDAP attribute | objectGUID | ipaUniqueID |
| User object classes | person, organizationalPerson, user | inetOrgPerson, posixAccount |

Включите [set_xauthrequest](https://oauth2-proxy.github.io/oauth2-proxy/7.8.x/configuration/overview/) и в защищённом `location /` примера nginx замените получение логина и передачу групп следующими директивами. Удалите прежние директивы для тех же полей. Сохраните `auth_request /oauth2/auth`, проверку HTTPS и изоляцию Unix-сокета.

```nginx
auth_request_set $cus_user $upstream_http_x_auth_request_preferred_username;
proxy_set_header X-CUS-User $cus_user;
proxy_set_header X-CUS-Groups "";
```

Примените `nginx -t`, затем перезагрузите nginx и перезапустите cus-gost-server. При недоступности каталога веб-доступ закрывается с HTTP 503. Неизвестный пользователь, отключённая учётная запись и отсутствие роли дают 403. Владелец новой заявки привязывается к ID объекта каталога. После перехода с прежнего режима старые заявки с владельцем `domain:…` останутся у оператора. Автоматического переназначения по имени нет. Машинное API и публичные URL цепочки и CRL работают независимо.

## Прозрачный вход Kerberos и второй фактор TOTP

Сервер ЦУС принимает подтверждённый логин от OAuth2 Proxy и проверяет роли через LDAPS. [Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#_kerberos) принимает Kerberos-билет по SPNEGO и проверяет второй фактор. Пароль, keytab и секрет TOTP не нужны процессу ЦУС.

### Отдельная область Keycloak

В дистрибутив сервера включён `keycloak-realm.example.json`. Это начальная настройка нового realm без пользователей, ключей, паролей, клиентов и привязок LDAP. Перед импортом замените `realm` на уникальное имя для выбранного каталога. В консоли Keycloak используйте **Create realm → Resource file → Create**. Не перезаписывайте рабочую область. Затем подключите LDAP и клиент OIDC по инструкции выше. Укажите новое имя realm в issuer URL прокси. Настройте точное соответствие домена, провайдера и логина.

В **Authentication → Flows** проверьте порядок и вложенность. Шаблон привязывает к Browser flow следующую схему.

```text
cus-combined
├── cus-combined-primary                  REQUIRED
│   ├── Kerberos                          ALTERNATIVE
│   └── Username Password Form            ALTERNATIVE
└── OTP Form                              REQUIRED
```

При наличии билета браузер переходит сразу к одноразовому коду. Без билета Keycloak запрашивает доменный пароль, затем код. OTP стоит после обеих альтернатив. Отдельная ветвь Cookie в этом потоке отсутствует. При новом прохождении потока Keycloak запрашивает TOTP повторно. Действующая сессия OAuth2 Proxy продолжает работать до окончания её срока, поэтому при переходе на MFA завершите прежние сессии прокси и Keycloak. Для проверки используйте свежий профиль браузера.

### Настройка Kerberos

1. Сверьте DNS, время на клиенте, контроллере и Keycloak. Определите внешний FQDN сервера входа. На стенде применялось имя `sso.cus.test`. Сервисный principal относится к Keycloak, даже когда пользователь начинает вход с адреса ЦУС.
2. Создайте отдельный HTTP principal в каждом домене. Назначайте его ровно одной служебной записи в рамках соответствующего Kerberos realm. Передайте Keycloak отдельный keytab с AES для каждого principal, доступный процессу только на чтение. В контейнере смонтируйте также `/etc/krb5.conf` с адресами KDC или настройте их поиск через DNS. Не включайте keytab в образ, пакет или репозиторий.
3. Откройте **User federation → LDAP → Kerberos integration**. Включите **Allow Kerberos authentication**. Оставьте **Use Kerberos for password authentication** выключенным, чтобы пароль проверялся через LDAPS. Пример проверенных значений приведён ниже.

| Параметр | Samba AD | FreeIPA |
| --- | --- | --- |
| Kerberos realm | PKI.TEST | IDM.TEST |
| Server principal | HTTP/sso.cus.test@PKI.TEST | HTTP/sso.cus.test@IDM.TEST |
| Kerberos principal attribute | userPrincipalName | krbPrincipalName |
| KeyTab, пример пути внутри Keycloak | /run/secrets/samba.keytab | /run/secrets/freeipa.keytab |

4. На рабочей станции настройте соответствие внешнего имени Keycloak нужному Kerberos realm. При одинаковом FQDN в двух независимых доменах на клиентах стенда применяли собственные секции `[domain_realm]`. Проверьте через `klist`, что после доменного входа есть пользовательский билет TGT.
5. В [Chromium](https://www.chromium.org/developers/design-documents/http-authentication/) ограничьте `AuthServerAllowlist` именем Keycloak. На стенде использовался нестандартный порт и значение `sso.cus.test,sso.cus.test:18443`. Для SPN без порта оставьте `EnableAuthNegotiatePort` выключенным. Делегирование пользовательских учётных данных не требуется. На Linux с Chromium 156 в чистом профиле первый запрос Negotiate показал форму пароля. После полного перезапуска с тем же профилем SPNEGO заработал. Такое поведение связано с [загрузкой GSSAPI в Chromium](https://chromium.googlesource.com/chromium/src/+/main/chrome/browser/net/system_network_context_manager.cc).
6. Проверьте новый вход. Браузер должен запросить билет для `HTTP/<имя Keycloak>`. При включённой MFA до ввода кода кабинет ЦУС открываться не должен. В журнале Keycloak после успешной проверки появляются LOGIN и CODE_TO_TOKEN.

### Регистрация TOTP

При первом входе пользователь регистрирует приложение-аутентификатор через **Configure OTP**. Перед выдачей привилегий оператора проверьте личность пользователя и завершите привязку второго фактора. Защитите процедуру сброса фактора. Не сохраняйте QR-код, секрет или действующие коды в заявках и журналах. В шаблоне применяются шесть цифр, период 30 секунд и запрет повторного использования кода.

## Публикация

Задайте уникальный `publication_id`, например `issue-a-2026` или `issue-b-2026`. Разрешены до 50 латинских букв, цифры, дефис и подчёркивание. Используйте новое имя при перевыпуске УЦ. До перезапуска выполните `directory-inspect` и проверьте целевые DN. На первом запуске делегируйте создание только нужных объектов, затем оставьте чтение и запись атрибутов списков отзыва в записях данного издателя. Ограничьте доступ клиентов к чтению по политике домена.

| Каталог | Объекты и данные |
| --- | --- |
| Samba AD | База P равна `CN=Public Key Services,CN=Services,<configurationNamingContext>`. Сертификат помещается в `CN=<id>,CN=AIA,P` класса [certificationAuthority](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/b59c4113-e324-4ab4-9904-7355e8881b95). Samba требует cACertificate и оба атрибута списков. В certificateRevocationList и authorityRevocationList записывается один полный подписанный CRL без ограничения области действия. Отдельная точка [cRLDistributionPoint](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/a31fedfa-b987-4843-91f5-0741e89da928) находится в `CN=<id>,CN=<id>,CN=CDP,P`. Отсутствующие контейнеры AIA и CDP создаются при наличии права. |
| FreeIPA | В `cn=cus-gost-<id>,cn=etc,<base_dn>` используются существующие классы nsContainer и [pkiCA](https://www.rfc-editor.org/rfc/rfc4523.html), атрибуты cACertificate;binary и certificateRevocationList;binary. [Штатные объекты сертификатов](https://www.freeipa.org/page/V4/CA_certificate_renewal) и служебные записи Dogtag остаются без изменений. |

Схема LDAP, доверие к корням, NTAuth, шаблоны, службы регистрации и сертификаты в учётных записях пользователей не изменяются. Ветвь не реализует протоколы автоматической регистрации Windows AD CS. LDAP дополняет HTTP-публикацию, URL в сертификатах сохраняются.

Служба сверяет подписанный CRL и сертификат УЦ при старте, после отзыва, после обновления CRL и каждые пять минут. Оператор также может нажать **Опубликовать в LDAP**. Запись проверяется повторным чтением DER. При несовпадении сертификата, неверной подписи, конфликте номера или попытке отката запись блокируется. Обновление атомарно в пределах одного объекта. При частичном сбое повторите публикацию после исправления прав. Локальный отзыв сохраняется. Смотрите `journalctl -u cus-gost-server`. Для отключения записи очистите `publication_id` и перезапустите службу. Опубликованные данные сохраняются.

## Проверки в Docker

В изолированной сети без опубликованных портов проверены Samba 4.17.12 и FreeIPA 4.13.4. Новый лес Samba содержал AIA, CDP, Certification Authorities, Certificate Templates, Enrollment Services, KRA и OID. Объекта NTAuthCertificates не было. FreeIPA содержала cn=certificates и cn=ca_renewal под cn=ipa,cn=etc, а также users, groups, computers и services под cn=accounts. В другом лесу проверьте фактическое состояние командой выше.

Для повторения на одноразовых контейнерах подготовьте следующие данные. Тесты создают записи со случайными именами, поэтому не запускайте их в действующем каталоге.

| CUS_TEST_DC | Контроллер | CA и закрытый JSON для привязки |
| --- | --- | --- |
| samba | dc.pki.test, домен pki.test | /var/lib/samba/private/tls/ca.pem и /root/bind.json |
| freeipa | ipa.idm.test, домен idm.test | /etc/ipa/ca.crt и /tmp/bind.json |

Создайте pki-operators с alice и отключённым blocked, pki-applicants с bob. В Samba используйте CN=Users, в FreeIPA штатный контейнер групп. Для тестовой привязки нужны права создания записей. В корне исходников укажите имя контейнера, провайдер и архитектуру процесса Linux.

```sh
set -eu
dc=cus-dc-050
provider=samba
arch=arm64
tmp=$(mktemp -d)
for pkg in directory agent
do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c "./internal/$pkg" -o "$tmp/dc.test"
  docker cp "$tmp/dc.test" "$dc:/tmp/dc.test"
  docker exec -e CUS_TEST_DC="$provider" "$dc" /tmp/dc.test -test.v
done
```

Повторите для FreeIPA. Тесты проверяют ГОСТ-публикацию, повторную запись, откат, конфликт УЦ и права. Веб-тест с ECDSA проверяет две цепочки под общим корнем, выпуск, отзыв и публикацию. В этих Go-тестах вход моделируется на границе прокси. Реальный браузерный сценарий проверяется отдельно.

### Сквозная проверка от 15 декабря 2026 года

В изолированных контейнерах запущены Keycloak 26.4.7, OAuth2 Proxy 7.13.0, nginx 1.30.9, Samba AD 4.17.12, FreeIPA 4.13.4 и два экземпляра ЦУС. Один realm и один клиент на каталог. Отдельный корень выключен после подписания двух выпускающих УЦ. Приложения и Keycloak использовали LDAP с проверкой TLS и учётными записями только для чтения. Запись публикаций в LDAP на этом стенде отключена. Для браузера использовались временные сертификаты с закреплением открытых ключей в тестовом профиле Chrome. Режим Keycloak start-dev предназначен только для воспроизведения теста.

Проверяйте в одноразовых доменах. Используйте разные профили браузера для каждой роли и входите через обычную форму Keycloak. Не добавляйте заголовки авторизации вручную.

| Шаг проверки | Результат в обоих доменах |
| --- | --- |
| Открыть /directory без сессии и войти как оператор | Переход на Keycloak, возврат через /oauth2/callback к запрошенной странице, HTTP 200 |
| Указать неверный пароль | Отказ на странице Keycloak |
| Войти пользователем вне групп | Keycloak принимает пароль, ЦУС отвечает 403 |
| Снять группу оператора при открытой сессии | Следующий запрос возвращает 403, восстановление членства возвращает доступ |
| Отключить учётную запись в каталоге | Открытая сессия получает 403, новый вход отклонён Keycloak |
| Подать CSR от заявителя | Заявка видна владельцу и оператору. Заявитель получает 403 для /directory |
| Выпустить клиентский сертификат ECDSA, скачать PEM, отозвать | Проверены clientAuth, цепочка и подпись CRL. OpenSSL с проверкой CRL сообщает certificate revoked |
| Сменить пароль только в каталоге | Вход с новым паролем проходит без изменения пользователя в Keycloak |
| Удалить cookie приложения, сохранив сессию Keycloak | Повторный обмен кода через callback без ввода пароля |
| Отключить связь ЦУС с каталогом | HTTP 503. После восстановления связи HTTP 200 |

В событиях обоих realm зарегистрированы LOGIN, CODE_TO_TOKEN и LOGIN_ERROR. Вход проверялся по доменному паролю через веб-форму. Проверки Kerberos и MFA проводились отдельно в тестовых доменах.

### Проверка Kerberos и MFA от 15 декабря 2026 года

На Samba AD выполнено присоединение Linux-клиента к домену и проверено членство. В FreeIPA зарегистрирован Linux-хост и проверена аутентификация его principal. На обеих станциях пользовательский TGT получен через kinit. Вход в графическую сессию ОС, PAM/SSSD и Windows не проверялись.

| Проверка | Samba AD и FreeIPA |
| --- | --- |
| Kerberos без второго фактора в отдельном тестовом потоке | Браузер открыл кабинет оператора без формы пароля. Подтверждены билет HTTP для нужного realm и обмен кода OIDC |
| Регистрация TOTP через страницу Keycloak | UPDATE_TOTP в обоих realm |
| Доменный пароль и неверный код | Осталась форма OTP, зарегистрирован LOGIN_ERROR |
| Доменный пароль и верный код | Открылся кабинет оператора |
| Kerberos и обязательный OTP | Без пароля появился запрос OTP. Возврат на /oauth2/callback и доступ к ЦУС произошли только после ввода верного кода |
| Импорт шаблона в отдельный realm Keycloak 26.4.7 | Проверены привязка Browser flow, вложенность и требования всех четырёх шагов |

Для SPNEGO использовался Chromium 156 в Linux-контейнерах. Для проверки парольной ветви использовался Chrome на macOS. Коды вычислялись программным тестовым аутентификатором. В проверку не входили аппаратные токены и мобильные приложения.
