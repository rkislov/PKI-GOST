# Работа с Linux-агентом ЦУС-ГОСТ

Инструкция предназначена для администратора машины, на которой нужен автоматический приём CRL и выпуск сертификатов. Пакет `cus-gost-agent` устанавливается отдельно от веб-сервера и настольного приложения. Для работы по расписанию используется systemd. [Таймеры systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html).

## Установка

```sh
sudo apt-get install systemd
sudo rpm -Uvh ./cus-gost-agent-0.5.0-alt1.x86_64.rpm
sudo systemd-sysusers /usr/lib/sysusers.d/cus-gost-agent.conf
sudo install -d -m 0750 -o root -g cus-gost-agent /etc/cus-gost-agent
sudo install -d -m 0700 -o cus-gost-agent -g cus-gost-agent /var/lib/cus-gost-agent
sudo install -m 0640 -o root -g cus-gost-agent \
  /usr/share/doc/cus-gost-agent/agent.example.json /etc/cus-gost-agent/agent.json
```

Для каждого УЦ укажите имя локальной папки, отпечатки SHA-256 сертификатов корня и издателя и HTTPS-адреса публикации. Получите отпечатки через независимый доверенный канал. Отпечаток вычисляется от полной DER-кодировки сертификата. Например, для сертификата в PEM:

```sh
openssl x509 -in issuer-a.pem -outform DER | sha256sum
```

- `servers` содержит origin издателя и его зеркал цепочки и CRL. Для второго издателя добавьте отдельную запись в `authorities`.
- `root_crls` содержит полные HTTPS URL корневого CRL. Агент проверяет корневой CRL и статус выпускающего УЦ.
- Если HTTPS использует внутренний CA, укажите файл `tls_ca_file` с доверенными сертификатами HTTPS. При пустом значении используется системное хранилище HTTPS.
- Для автоматической регистрации добавьте блок `enrollment`. Укажите адрес выпускающего сервера, отдельный машинный токен, точные CN и DNS, профиль, алгоритм и порог перевыпуска. Эти данные должны совпадать с настройками оператора. Параметр `enrollment` можно опустить для узлов, которым нужны только цепочка и CRL.

```sh
sudo systemctl daemon-reload
sudo systemctl start cus-gost-agent.service
sudo systemctl enable --now cus-gost-agent.timer
systemctl list-timers cus-gost-agent.timer
sudo journalctl -u cus-gost-agent.service -n 50
```

## Регистрация, загрузка и перевыпуск

Первый запуск создаёт закрытый ключ и CSR на Linux-машине. На сервер отправляется только подписанный CSR. До одобрения агент показывает статус ожидания и повторяет запрос с тем же идентификатором. После одобрения агент сверяет подпись издателя, ключ CSR и актуальные CRL. Пример путей для `issuer-a`:

| Файл | Назначение |
| --- | --- |
| `/var/lib/cus-gost-agent/issuer-a/issuer.crl` | Проверенный полный CRL выпускающего УЦ в DER |
| `/var/lib/cus-gost-agent/issuer-a/root.crl` | Проверенный полный CRL корня в DER |
| `/var/lib/cus-gost-agent/issuer-a/chain.pem` | Проверенная цепочка УЦ |
| `/var/lib/cus-gost-agent/issuer-a/current/certificate.pem` | Текущий сертификат |
| `/var/lib/cus-gost-agent/issuer-a/current/identity.pem` | Сертификат, цепочка и закрытый ключ для службы |
| `/var/lib/cus-gost-agent/issuer-a/current/request.der` | Исходный публичный CSR |

Активная ссылка `current` переключается целиком после проверки нового комплекта. По достижении порога `renew_before_days` агент создаёт новый ключ и новый CSR. Старый сертификат доступен через `current` до установки одобренной замены. Историю каталогов `versions` обрабатывайте как закрытый материал. Настройте потребителей сертификата на чтение файлов из разрешённого каталога или перенос комплекса проверенным механизмом развёртывания. Утилита сама не перезапускает nginx или OpenVPN.

## Ручная проверка

```sh
sudo -u cus-gost-agent cus-gost-agent check --authority issuer-a
sudo systemctl start cus-gost-agent.service
sudo journalctl -u cus-gost-agent.service --since today
```

`check` проверяет уже сохранённые материалы без сетевых запросов. При недоступности сети `sync` использует ещё действующий подписанный список из кэша. Если список истёк, его подпись неверна или издатель отозван, соответствующая запись завершается ошибкой. Агент отклоняет CRL с номером ниже уже принятого. Сертификат, отозванный выпускающим УЦ, требует решения оператора.

Если оператор отклонил заявку, исправьте конфигурацию и запустите:

```sh
sudo -u cus-gost-agent cus-gost-agent retry --authority issuer-a
sudo systemctl start cus-gost-agent.service
```

Новый запуск зарегистрирует новый CSR. Пока заявка рассматривается, `retry` защищает её от случайной замены.
