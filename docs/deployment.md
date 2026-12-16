# Развёртывание серверной PKI ЦУС-ГОСТ

Инструкция предназначена для администратора инфраструктуры. Серверный пакет устанавливается на Linux с systemd. Интерфейс и ресурсы встроены в отдельный Go-бинарник. Служба принимает HTTP только через локальный Unix-сокет. HTTPS и доменную аутентификацию обслуживает nginx с OAuth2 Proxy и корпоративным OIDC-провайдером.

При использовании ролей Samba AD или FreeIPA и публикации в LDAP примените [настройки доменного каталога](directory.md) до запуска службы.

Для автоматического выпуска, проверки статуса и настройки аппаратного ДСЧ см. [настройку OCSP, ACME и hw_random](protocols.md). Все три возможности выключены по умолчанию.

## Схема размещения

| Узел | Роль | Материалы |
| --- | --- | --- |
| CA-ROOT | Автономный корневой УЦ. Включается для выпуска, отзыва или перевыпуска сертификатов УЦ и обновления корневого CRL | Закрытый ключ корня, журнал, резервная копия |
| ISSUE-A | Первый выпускающий УЦ с собственным веб-интерфейсом и API | Ключ A, сертификат A, цепочка A → ROOT, отдельный журнал и CRL A |
| ISSUE-B | Второй выпускающий УЦ со своим интерфейсом и API | Ключ B, сертификат B, цепочка B → ROOT, отдельный журнал и CRL B |
| DIST и зеркало | Публикация корневого сертификата, корневого CRL и зеркал публичных файлов A и B | Только подписанные публичные материалы |

Храните A и B как независимых издателей. Для каждого задайте свой DNS, URL CRL, ключ и журнал. Запрос, принятый A, обслуживается A. При недоступности A узел B продолжает выпуск по своему журналу. Копии публичных файлов A позволяют проверять сертификаты A во время простоя. Для одного УЦ `servers` в настройке агента перечисляет издателя и его публичные зеркала. Несколько УЦ задаются отдельными записями. [Двухуровневая AD CS](https://learn.microsoft.com/en-us/training/modules/certificate-services-root-issuing-authority/), [профиль X.509 и CRL](https://www.rfc-editor.org/rfc/rfc5280.html).

## Выпуск двух промежуточных УЦ

1. Установите Standalone Root CA на выделенный Windows Server. До выпуска настройте стабильный URL корневого CDP на DIST, автономный цикл обновления CRL и резервное копирование ключа и базы. Срок корневого CRL должен покрывать запланированный интервал, когда корень выключен. Для стандартного TLS подходят RSA и SHA-256. [Порядок установки автономного корня](https://learn.microsoft.com/en-us/training/modules/certificate-services-root-issuing-authority/).
2. На каждом выпускающем сервере под учётной записью службы создайте свой CSR. Пакет ниже создаёт эту запись через `systemd-sysusers`. Пример для A приведён отдельно. Для B замените имя и выполните команду на втором сервере.

   ```sh
   sudo -u cus-gost-server cus-gost-server issuer-csr \
     --name 'Organization Issuing CA A' --algorithm rsa \
     --out /var/lib/cus-gost-server/staging
   ```

3. Перенесите на автономный корень только `issuer.csr` с каждого сервера. На Windows зарегистрируйте их через `certreq -submit`, проверьте утверждённые имена и утвердите заявки в консоли CA. Для заявки в ожидании заберите результат через `certreq -retrieve <RequestID> issuer-a.cer`. Используйте политику подчинённого УЦ. Проверьте у каждого итогового сертификата критическое ограничение `CA:TRUE, pathlen:0`, назначения `Certificate Sign` и `CRL Sign`, отсутствие EKU конечной сущности, совпадение срока с политикой корня и URL корневого CRL. Эти свойства задаёт политика корня при подписании. Установщик ЦУС отклонит цепочку с недопустимой глубиной. [Команды certreq](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1).
4. Выгрузите корневой сертификат командой `certutil -ca.cert root.cer`, сформируйте полный корневой CRL командой `certutil -crl` и опубликуйте файлы на DIST и зеркале. Проверьте HTTP-ответы и срок CRL до выключения ROOT. Если .cer выдан в DER, преобразуйте его в PEM командой `openssl x509 -inform DER -in issuer-a.cer -out issuer-a.pem`. Аналогично подготовьте `root.pem`. Соберите `chain.pem` в порядке выпускающий сертификат, затем корневой. [Публикация CRL AD CS](https://learn.microsoft.com/en-us/windows-server/networking/core-network-guide/cncg/server-certs/copy-the-ca-certificate-and-crl-to-the-virtual-directory), [экспорт корневого сертификата](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/export-root-certification-authority-certificate).
5. Сценарий Windows выше предназначен для обычного TLS. Возможность подписания ГОСТ-CSR с Windows-корня зависит от криптопровайдера. Проверка с вашей версией Windows Server и криптопровайдером входит в приёмку.

## Вариант с автономным корнем ЦУС-ГОСТ

В той же топологии можно использовать собственный автономный корень на отдельном Linux-узле. На ROOT установите тот же серверный RPM и используйте только команды `root-*`. Для ГОСТ 256 создайте оба запроса выпускающих УЦ через `issuer-csr --algorithm gost-256`. Для новой иерархии ГОСТ 512 используйте сборку с поддержкой `gost-512` на всех узлах и замените `gost-256` на `gost-512` в `root-init` и обоих вызовах `issuer-csr`. Для ACME используйте [пример конфигурации сервера](../packaging/headless/server-gost512-acme.example.json). Для обычного TLS можно использовать `rsa` или `ecdsa`. На ROOT создайте отдельный рабочий каталог владельца ключа с правами 0700 и отдельный каталог для вывода открытых файлов. Команды запускаются администратором ROOT в его закрытом сеансе.

```sh
cus-gost-server root-init --data-dir /srv/cus-root/private \
  --name 'Organization Offline Root' --algorithm gost-256 \
  --days 3650 --crl-days 90 --crl-url https://distribution.pki.example.org/root.crl
cus-gost-server root-sign --data-dir /srv/cus-root/private \
  --csr /srv/cus-root/incoming/issuer-a.csr --out /srv/cus-root/out/chain-a.pem --days 730
cus-gost-server root-sign --data-dir /srv/cus-root/private \
  --csr /srv/cus-root/incoming/issuer-b.csr --out /srv/cus-root/out/chain-b.pem --days 730
cus-gost-server root-publish --data-dir /srv/cus-root/private --out /srv/cus-root/out
```

Команды `root-sign` возвращают серийный номер соответствующего сертификата УЦ. Запишите его в журнал. Перенесите `chain-a.pem` и `chain-b.pem` на соответствующие узлы. Команда `root-publish` выводит путь к публичному подкаталогу с `ca-chain.pem` и `issuer.crl`. Скопируйте их на DIST как `root.pem` и `root.crl`. Сохраните резервную копию закрытого каталога и выключите ROOT. Для планового CRL используйте `root-crl --data-dir /srv/cus-root/private`. Для отзыва сертификата издателя используйте `root-revoke --data-dir /srv/cus-root/private --serial <hex> --reason 2` при компрометации ключа. Опубликуйте обновлённый CRL на DIST и зеркалах и обновите его локальные копии на обоих выпускающих УЦ.

## Установка на ISSUE-A и ISSUE-B

Установите RPM архитектуры вашей машины. При сборке из репозитория запустите `packaging/build-headless-rpms.sh` на ALT Linux с Go, `rpm-build` и `rpm-macros-systemd`. Системную учётную запись и закрытые каталоги создайте перед переносом ключей и настройкой службы.

```sh
sudo apt-get install systemd
sudo rpm -Uvh ./cus-gost-server-0.7.1-alt1.x86_64.rpm
sudo systemd-sysusers /lib/sysusers.d/cus-gost-server.conf
sudo install -d -m 0700 -o cus-gost-server -g cus-gost-server /var/lib/cus-gost-server
sudo install -d -m 0750 -o root -g cus-gost-server /etc/cus-gost-server
sudo install -m 0640 -o root -g cus-gost-server \
  /usr/share/doc/cus-gost-server/server.example.json /etc/cus-gost-server/server.json
```

Подготовьте `chain.pem` на каждом сервере в каталоге `staging` учётной записи службы. Для нового ключа, под которым сертификаты ещё не выдавались, задайте `--fresh`. При переносе рабочего УЦ загрузите его последний полный прямой CRL через `--baseline <файл>`, сохранив прежний URL CRL и отдельно перенеся необходимый журнал. Опция baseline переносит списки отзыва, а журнал заявок и сертификатов переносится резервным копированием рабочего состояния соответствующего приложения.

```sh
sudo -u cus-gost-server cus-gost-server import-issuer \
  --chain /var/lib/cus-gost-server/staging/chain.pem \
  --key /var/lib/cus-gost-server/staging/issuer.key \
  --crl-url https://issue-a.pki.example.org/pki/issuer.crl --fresh
```

После импорта рабочая копия ключа находится внутри закрытого хранилища. Обращайтесь с каталогом staging и резервными копиями как с закрытыми ключами. Задайте в `server.json` точный HTTPS origin, разрешённые профили и группы. Путь `root_crl_file` указывает на локальную копию корневого CRL, доступную службе для чтения. По умолчанию в примере это `/etc/cus-gost-server/root.crl`. Переносите обновлённый подписанный список с DIST на оба узла с заменой файла через rename. Перед каждым выпуском сервер проверяет подпись и срок этого списка и статус промежуточного УЦ. Для серверных профилей нужен SAN. Срок профиля ограничен 397 днями и сроком сертификата выпускающего УЦ. На каждом сервере задавайте семейство алгоритмов, совместимое с ключом этого УЦ.

## Доменный вход и HTTPS

1. В Keycloak подключите AD через LDAP с TLS и сопоставьте доменные группы с OIDC claim `groups`. Проверьте, что claim содержит путь группы ровно в том виде, который указан в `server.json`. Для пользователей и операторов заведите отдельные группы. Используйте неизменяемый идентификатор OIDC subject в прокси; сохраните существующие учётные записи в провайдере, чтобы связь с заявками не менялась. Для входа с текущим доменным билетом настройте Kerberos bridge в Keycloak. Вход через доменную форму также поддерживается. [Федерация AD и Kerberos в Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#_ldap).
2. Для каждого узла создайте отдельный конфиденциальный OIDC-клиент, включите Standard Flow и S256 PKCE, зарегистрируйте точный URL `https://<узел>/oauth2/callback`. Отключите direct access grants для этого клиента. Настройте область `groups`. Возьмите `oauth2-proxy.example.cfg` из пакета. Задайте секреты `OAUTH2_PROXY_CLIENT_SECRET` и `OAUTH2_PROXY_COOKIE_SECRET` через защищённый файл окружения службы OAuth2 Proxy. Используйте SSH/консоль администратора для передачи секретов. Сокет OAuth2 Proxy в примере слушает только loopback. [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/), [рекомендации OAuth 2.0](https://www.rfc-editor.org/info/rfc9700/).
3. Установите nginx с модулем `http_auth_request`. Используйте `nginx.example.conf` из пакета и подставьте имена серверов и пути сертификата HTTPS. Добавьте фактического пользователя worker nginx в группу `cus-gost-server`. Для доменных маршрутов nginx перезаписывает заголовки идентификации из доверенного ответа прокси. API и публичные маршруты очищают заголовки идентификации. Доступ к Unix-сокету предоставляется только службе ЦУС и этому nginx. [Модуль auth_request](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html).

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cus-gost-server.service
sudo nginx -t
sudo systemctl restart nginx
sudo systemctl status cus-gost-server.service
sudo journalctl -u cus-gost-server.service -n 50
```

## Машинная регистрация и публикация

Для каждой Linux-машины выпустите отдельный случайный токен командой `cus-gost-server token`. Поместите `token_sha256` только в запись соответствующей машины в `server.json`. Передайте `token` администратору машины по защищённому каналу. Разрешите точные CN и DNS-имена и минимум необходимых профилей. Для нового токена замените хеш и перезапустите службу. Разрешения токена ограничены машинной регистрацией и чтением её заявок. Каждую заявку утверждает оператор.

У каждого выпускателя доступны `/pki/chain.pem` и `/pki/issuer.crl`. После отзыва новый список доступен сразу. Служба ежечасно проверяет срок и переподписывает список, когда до окончания остаётся менее суток. Размещайте CRL корня отдельно по URL из сертификатов издателей. Для зеркала A и B реплицируйте их файлы отдельно, сохраняя HTTPS URL из конфигурации агентов, номера CRL и подписи. На зеркалах используйте замену файлов через rename. Расписание копирования зеркал настраивается на инфраструктуре, которая обслуживает публичную раздачу.

## Приёмка и обслуживание

- Проверьте вход участника и оператора из домена. Участник должен видеть только свои заявки. Проверьте отказ при прямой подстановке заголовков идентификации через публичный nginx.
- Выдайте по одной тестовой паре сертификатов через A и B. Отзовите сертификат A и проверьте, что агент видит отзыв у A и сохраняет работоспособность B.
- Выключите ROOT. Повторите выпуск через A и B. Затем остановите A и убедитесь, что B выдаёт свои сертификаты, а зеркало A продолжает раздавать актуальный CRL A.
- Проверяйте срок корневого CRL по каждому публичному URL. Запланируйте сеанс на автономном корне до `nextUpdate`. При отзыве издателя сформируйте и опубликуйте новый корневой список на DIST и зеркалах. Клиент проверяет отзыв издателя по корневому CRL.
- Для резервного копирования остановите службу и сохраните её состояние и конфигурацию раздельно, с контролем доступа и шифрованием копии. При перенесении экземпляра сохраните его URL CDP, номера CRL и верните прежний экземпляр только после согласованного переключения. Для расследований сохраняйте события `journalctl -u cus-gost-server` в централизованном журнале.

[Инструкция оператору УЦ](operator.md) · [Инструкция администратору Linux-клиента](linux-agent.md)
