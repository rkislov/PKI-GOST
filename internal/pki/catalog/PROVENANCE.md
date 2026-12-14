# Сертификаты государственных УЦ

Каждый сертификат включён в двух форматах с одинаковым именем файла и расширениями `.der` и `.pem`.

| Имя в пакете | Сертификат | Список отзыва |
| --- | --- | --- |
| guc26 | [Скачать](http://crl.gosuslugi.ru/cdp/guc2026.crt) | [Скачать CRL](http://crl.gosuslugi.ru/cdp/guc2026.crl) |
| guc22 | [Скачать](http://crl.gosuslugi.ru/cdp/guc2022.crt) | [Скачать CRL](http://crl.gosuslugi.ru/cdp/guc2022.crl) |
| guc21 | [Скачать](http://reestr-pki.ru/cdp/guc2021.crt) | [Скачать CRL](http://reestr-pki.ru/cdp/guc2021.crl) |
| fk26 | [Скачать](http://crl.roskazna.ru/crl/ucfk_2026.crt) | [Скачать CRL](http://crl.roskazna.ru/crl/ucfk_2026.crl) |
| fk26-1 | [Скачать](http://crl.roskazna.ru/crl/ucfk_2026_1.cer) | [Скачать CRL](http://crl.roskazna.ru/crl/ucfk_2026_1.crl) |
| cbr25 | [Скачать](http://crl1.ca.cbr.ru/aucbr-F2F41239BBBBD2F5A5BB37E873CDD17197840033.cer) | [Скачать CRL](http://crl1.ca.cbr.ru/aucbr-F2F41239BBBBD2F5A5BB37E873CDD17197840033.crl) |
| cbr23 | [Скачать](http://crl1.ca.cbr.ru/aucbr-D944F67B23B815C9803690ECFE34B2C5F09652A2.cer) | [Скачать CRL](http://crl1.ca.cbr.ru/aucbr-D944F67B23B815C9803690ECFE34B2C5F09652A2.crl) |
| cbr21 | [Скачать](http://crl1.ca.cbr.ru/aucbr-E32A8B7149692178FBDE279355947A99E4B04AA4.cer) | [Скачать CRL](http://crl1.ca.cbr.ru/aucbr-E32A8B7149692178FBDE279355947A99E4B04AA4.crl) |

Публикации ведомств доступны на [ФНС России](https://www.nalog.gov.ru/rn77/related_activities/ucfns/ccenter_res/), [Казначейство России](https://moscow.roskazna.gov.ru/gis/udostoveryayuschiy-centr/kornevye-sertifikaty-i-spiski-annulirovannyh-sertifikatov) и [Банк России](https://cbr.ru/certification_center_br/resursy_udostoveryayuschego_centra/). Установка пакета сохраняет открытые сертификаты в каталоге приложения. Добавление доверия в операционной системе выполняет администратор отдельно.

## Где скачать CRL для ручной загрузки

На компьютере с интернетом откройте ссылку из поля **CRL Distribution Points** проверяемого сертификата. Если выбираете список на сайте УЦ, сверяйте издателя и редакцию сертификата.

| Издатель | Где взять список |
| --- | --- |
| Головной УЦ Минцифры | [ГУЦ 2026](http://crl.gosuslugi.ru/cdp/guc2026.crl), [ГУЦ 2022](http://crl.gosuslugi.ru/cdp/guc2022.crl), [ГУЦ 2021](http://reestr-pki.ru/cdp/guc2021.crl) |
| Федеральное казначейство | [Каталог списков отзыва УЦ ФК](http://crl.roskazna.ru/crl/), [инструкция на сайте Казначейства](https://moscow.roskazna.gov.ru/gis/udostoveryayuschiy-centr/kornevye-sertifikaty-i-spiski-annulirovannyh-sertifikatov) |
| Банк России | [Ресурсы УЦ Банка России](https://cbr.ru/certification_center_br/resursy_udostoveryayuschego_centra/), раздел «Список аннулированных сертификатов» нужного года |

Перенесите файл на компьютер с ЦУС-ГОСТ. Откройте **«Сертификаты»**, выберите проверяемый сертификат и нажмите **«Загрузить CRL из файла…»**. Поддерживаются файлы PEM и DER. Приложение проверяет подпись издателя, срок и применимость списка к сертификату.
