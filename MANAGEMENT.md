# Guardian Lite 0.28.69 – Schutzverwaltung und Plesk-Praxistest

Der Turnstile-Anmeldeschutz bietet feste WordPress-, Joomla- und allgemeine Login-Profile. Waehle das Profil je Domain; bekannte API-Pfade und WordPress XML-RPC werden in den neuen Profilen nicht herausgefordert.

## Navigation

Die Guardian-Oberflaeche ist an ein Dashboard mit Hauptbereichen angelehnt. **Dashboard**, **Malware Scanner**, **Incidents**, **Firewall**, **Webschutz & PHP**, **Docker** und **Verwaltung** enthalten Guardian-Funktionen. Jeder Unterpunkt zeigt eine eigene Modulansicht; Scanstart und letzter Bericht sind getrennt. Webschutz, PHP-Runtime und Reputation sind in Guardian Teil-/Manuell-Integrationen, kein vollstaendiger Funktionsumfang vergleichbarer Komplettloesungen.

## Voraussetzungen und Reichweite

Plesk Obsidian **18.0.55 oder neuer**, Linux und Python >=3.8. Die sichere stdin-Schnittstelle von `pm_ApiCli::callSbin` wird fuer API-Schluessel verwendet. Nur direkt angemeldete Administratoren koennen Verwaltungsaktionen ausfuehren. Alle neuen aktiven Funktionen sind nach Installation aus.

## Systemkomponenten je Funktion

Es muessen nur die Komponenten fuer Funktionen installiert werden, die du verwendest. Guardian installiert keine Betriebssystempakete selbst.

| Funktion | Benoetigt |
|---|---|
| Docker-Verwaltung | Vorhandene Docker CLI und laufender Docker-Daemon; fuer Compose-Projekte Docker Compose v2 (`docker compose`). Guardian installiert oder aktiviert Docker nicht. Root-eigene Compose-Dateien lassen sich erst bearbeiten, wenn auch ihre Elternverzeichnisse root-eigen und nicht gruppen-/weltbeschreibbar sind. |
| Scans, Historie, Quarantaene, Baselines/Reparatur | ClamAV `clamscan` und aktuelle Signaturen, z. B. unter Debian/Ubuntu `apt install clamav clamav-freshclam`; Signaturen mit `freshclam` aktualisieren. |
| Fail2Ban-Anzeige und IP-Aktionen | Fail2Ban (`fail2ban-client`) und mindestens ein konfiguriertes Jail. Guardian erstellt keine Jails. |
| CrowdSec-Entscheidungen | Optional CrowdSec (MIT) mit laufendem lokalen Dienst und lesbarem `cscli`; Guardian liest maximal 50 aktive Entscheidungen. Keine Installation/Registrierung, Community-Listen oder Bouncer durch Guardian. Einzelne IP-`ban`-Entscheidungen lassen sich in den Plesk-Bestaetigungsablauf uebernehmen. |
| E-Mail-Warnungen | Lokaler Sendmail-kompatibler Mailtransport oder in Plesk funktionierender Mailtransport. |

Die read-only Plesk-Regelliste zeigt IDs und weist zusaetzlich auf mehrere Eintraege hin,
deren sichtbare Aktions-, Richtungs-, Klassen-, Quellen- und Portfelder
einschliesslich Regelname identisch sind. Das kann beabsichtigt sein; weitere
Plesk-Regelfelder werden nicht verglichen. Duplikate muessen anhand ihrer IDs
im Plesk-Firewall-Modul geprueft werden.
Sentinel aendert oder loescht sie nicht.

### Globale Fail2Ban-Defaults

Der Fail2Ban-Bereich verwaltet neben den bisherigen Jail-Overrides auch
`MaxRetry`, `FindTime` und `BanTime` in der Guardian-eigenen `[DEFAULT]`-
Sektion. Änderungen sichern die komplette Guardian-Konfiguration, erhalten
vorhandene Jail-Abschnitte und verlangen einen vollständigen Fail2Ban-Reload.
Die UI weist vor dem Reload auf die mögliche Unterbrechung hin. Ein
Konfigurationstest, Laufzeitprüfung und Rollback sind eingebaut; Fail2Ban legt
über seine CLI jedoch nicht offen, ob ein Jail einen Wert tatsächlich aus
`[DEFAULT]` erbt. Die Funktion erstellt keine Jails, Filter oder Actions und
wurde in diesem Release nicht live auf dem Plesk-Server angewendet.

Fehlgeschlagene Malware-Warnungen werden bis zu 100 Eintraege root-privat gespeichert und beim stuendlichen Plesk-Task mit wachsendem Abstand bis zu sechs Mal erneut uebergeben. Der Administrator kann den Versuch manuell starten. Plesk zeigt Warteschlangenstand und letzten Transportfehler; eine erfolgreiche lokale Annahme belegt nicht die Zustellung zum Empfaenger.

### Docker-Umgebungen

Der Docker-Menuepunkt zeigt bis zu 100 vorhandene Container und Compose-Projekte.
Containeraktionen umfassen Start/Stop/Neustart, bis zu 100 Logzeilen, CPU-/RAM-
und Neustartlimit-Aenderungen sowie das Loeschen gestoppter Container. Das
Anlegen einzelner Container erlaubt nur benannte Volumes und explizite
Portbindungen; lokale Bindung auf `127.0.0.1` ist voreingestellt. Hostpfade,
Socket-Mounts, `exec` und privilegierte Optionen sind keine Standalone-UI-Aktionen.

Compose-Projekte koennen gestartet, gestoppt, neu gestartet oder entfernt
werden. Compose-Dateien koennen nur bearbeitet werden, wenn sie root-eigen
sind und alle Elternverzeichnisse root-eigen sowie nicht gruppen-/weltbeschreibbar
sind. Die Oberflaeche validiert die YAML-Datei mit `docker compose config`,
erstellt vor jedem Speichern/Wiederherstellen eine root-private Sicherung und
wendet sie nicht automatisch an. Das getrennte `up` kann beliebige Compose-
Funktionen ausfuehren, einschliesslich Host-Mounts, Capabilities und
privilegierten Containern: vor dem Anwenden die vollstaendige Datei und
Imagequellen pruefen. Diese Funktion ist daher nur fuer vertrauenswuerdige
Plesk-Administratoren bestimmt.
Der Editor markiert moegliche Klartext-Zugangsdaten anhand ihrer Variablennamen,
zeigt dabei keine Werte an und ersetzt weder Rotation noch die Pruefung bereits
gespeicherter Sicherungen.

Container- und Compose-Loeschaktionen loeschen keine Images oder Volumes.
Compose-Down entfernt Stack-Container und generierte Netze; Sentinel-eigene
Projektdefinitionen koennen separat geloescht werden, nachdem ihr Compose-Down
erfolgreich war. Die YAML-Datei wird vorher gesichert und kann ueber das
angezeigte Backup wiederhergestellt werden. Es gibt keine
automatische Docker-Installation, Imagebereinigung oder Volumeloeschung.
| Dateiwache | Linux `inotify` (Kernel-Schnittstelle); kein zusaetzliches PHP-Modul. |
| Plesk-Firewall-Status | Optionale Plesk-Erweiterung **Firewall**. Die Installation allein aktiviert keine Regeln. Die Erweiterung ist keine Voraussetzung fuer andere Guardian-Funktionen. |
| Plesk-Firewall-Regeln | Plesk Firewall muss installiert und aktiv sein; Plesk-CLI `plesk ext firewall` und der dazugehoerige Dienst muessen funktionieren. `firewalld` darf laut Plesk nicht parallel betrieben werden. |
| Dashboard-Laenderkarte | Debian 13/Ubuntu: `python3-maxminddb` plus DB-IP-Lite Country MMDB unter `/var/lib/guardian-lite/management/dbip-country-lite.mmdb`; die Datei wird monatlich aktualisiert und ist nicht im Erweiterungs-ZIP enthalten. |

Die kommentierte Guardian-IP-Ausnahmeliste verhindert nur kuenftige Guardian-eigene Sperren fuer eingetragene Netze. Sie ist keine Freischaltung in der Plesk-, Betriebssystem- oder Provider-Firewall.

### Laenderkarte gesperrter IP-Adressen

Das Dashboard zeigt lokal geortete, eindeutige oeffentliche IPs aus den begrenzt gelesenen aktiven Fail2Ban-/CrowdSec-Sperren und den letzten blockierten WAF-Auditereignissen. Es gibt keine GeoIP-Netzwerkanfrage und keine vollstaendige Langzeitstatistik. CrowdSec-CIDR-Netze werden nicht in einzelne IP-Adressen expandiert. Die Anzeige ist auf maximal 500 IPs, die WAF-Logauswertung auf den vorhandenen kleinen aktuellen Logausschnitt begrenzt.

Auf Debian/Ubuntu benoetigt die optionale Karte `python3-maxminddb` und die aktuelle [DB-IP Lite Country MMDB](https://db-ip.com/db/lite.php) im genannten Pfad. DB-IP Lite ist kostenfrei unter CC BY 4.0, hat weniger Genauigkeit/Abdeckung als kommerzielle Daten und muss monatlich aktualisiert werden. Nach dem Abruf die GZIP-Datei testen, entpackte MMDB-Datei root-eigen mit Modus `0600` ablegen und eine root-private `dbip-country-lite.license` mit mindestens `Provider: DB-IP Lite`, `Release: YYYY-MM` und `License: CC BY 4.0` daneben ablegen. Auf der Downloadseite steht die aktuelle Datei. `python3-maxminddb` kann mit `python3 -c 'import maxminddb; print(maxminddb.open_database("/var/lib/guardian-lite/management/dbip-country-lite.mmdb").metadata())'` geprueft werden. Ist Datei, Metadaten oder Modul nicht verfuegbar, zeigt Guardian einen Hinweis statt einer leeren oder erfundenen Karte.

Die Laenderzuordnung ist nur ein ungefaehrer Netzstandort: VPNs, Forward-Proxies, Mobilfunk und Anycast-/CDN-Adressen koennen den Standort des Providers ausweisen. Sie identifiziert keine Person oder den tatsaechlichen Besucherort. Der Dashboard-Fuss nennt DB-IP und Natural Earth.
| Guardian-WAF/HTTP-Limits | Apache-ModSecurity **v2**, geladenes `mod_unique_id`, `SecDataDir` und Plesk-WAF fuer wirksames Blockieren. In Plesk ueber Installer/Komponentenverwaltung einrichten und danach Guardian-Vorschau pruefen. |
| OWASP CRS | `gnupg` (GPG-Signaturpruefung), Apache ModSecurity v2 und geladenes `mod_unique_id`. CRS wird signaturgeprueft bereitgestellt, erst nach ausdruecklicher Admin-Aktion eingebunden und vor Reload per Apache-Konfigurationstest geprueft. |
| Snuffleupagus | Pro verwaltetem Plesk-PHP-FPM-Handler das passende Entwicklerpaket, z. B. `plesk-php83-dev`, ausserdem `git`, `gcc`, `make`, `autoconf`; Handler-Version 8.0–8.5. Beispiel Debian/Ubuntu: `apt install plesk-php83-dev git gcc make autoconf`. |
| Turnstile-Bot-Challenge | PHP-cURL fuer genau den ausgewählten Plesk-PHP-Handler, HTTPS-Ausgangsverbindung und eigene Cloudflare-Site-/Secret-Keys. Kein globales `php-curl`, falls die Domain einen separaten Plesk-Handler nutzt. |
| WordPress-Core-Pruefsummen | WP-CLI als root-eigene Datei unter `/usr/local/bin/wp`, `/usr/bin/wp` oder `/bin/wp`; systemweite PHP-CLI und ausgehender HTTPS-Zugriff auf WordPress.org. Guardian installiert WP-CLI nicht. |
| WordPress.org-Themes | Root-Verwaltung, lesbarer WordPress-Docroot und HTTPS-Zugriff auf `api.wordpress.org` und `downloads.wordpress.org`; WP-CLI wird hier nicht benoetigt. Pro Domain maximal 40 Theme-Verzeichnisse, 128 MiB Theme-Archive und 512 MiB entpackte Daten je Pruefung. |
| Joomla-Core-Pruefsummen | Root-Verwaltung, Joomla-Core-Manifest und HTTPS-Zugriff auf `getpanopticon.com`; pro Domain hoechstens 30.000 Eintraege, 2 MiB komprimierte und 16 MiB entpackte Hashliste sowie 180 Sekunden Dateipruefung. |
| CMS-Datenbank-Signaturscan | WordPress: root-eigene WP-CLI; Joomla/Magento: root-eigenes `mysqldump` oder `mariadb-dump`; jeweils aktuelle ClamAV-Signaturen. Joomla/Magento benoetigen statische Datenbankwerte in den CMS-PHP-Konfigurationen. Der Export wird bis 512 MiB durch eine Pipe geleitet, nicht auf Platte geschrieben. |
| AbuseIPDB | HTTPS-Ausgangsverbindung und eigener API-Key; kein Serverpaket. |

## Speicher, Quotas und Aufbewahrung

Unter **Verwaltung → Speicher & Backups** zeigt Guardian pro Bereich die belegten Bytes und Dateien sowie den freien Speicher des Dateisystems an. Fuer Domains mit Baselines erscheinen Belegung, 128-MiB-Quote und Restquote. Die gemessenen Bereiche sind PHP-/WAF-Backups, Good-File-Baselines, Reparaturprotokolle und Scan-Berichte. Eine unvollstaendige Dateisystemmessung wird markiert.

Baselines sind auf 20 Verzeichnisse, 512 MiB Gesamtspeicher, 128 MiB je Domain, 64 MiB und 5000 Dateien pro Baseline begrenzt. PHP-/WAF-Backups sind auf 200 Eintraege und 256 MiB begrenzt. Bei voller Quote wird eine neue Sicherung vor einer Aenderung abgelehnt. Guardian loescht alte Sicherungen nie automatisch. Neben der Einzelloeschung gibt es eine einmalige Aufbewahrungsvorschau: Der Administrator legt 30 bis 3650 Tage fest und bestaetigt danach separat die angezeigten Kandidaten. Die jeweils drei neuesten Backups je Typ/Ziel bleiben erhalten; Baselines behalten die drei neuesten je Domain. Aktive WAF-Rollbacks, ausgewaehlte Baselines, Auto-Reparatur-Quellen, unvollstaendige oder undatierte Baselines sowie alte WAF-Engine-Backups werden nicht automatisch vorgemerkt. Der Bestand wird vor dem Loeschen erneut geprueft; hat er sich seit der Vorschau geaendert, wird die Bestaetigung abgelehnt. Vor jeder Bereinigung VPS-Snapshot und externe Sicherung pruefen.

## Aenderungsprotokoll

Schreibende Verwaltungsaktionen ueber den Manager erzeugen vor und nach der Aktion je einen Eintrag in `/var/lib/guardian-lite/management/config-audit.jsonl`. Eintraege enthalten den Plesk-Login, Aktion, Zeit, Erfolg/Fehler, SHA-256-Fingerprints der Manager-Konfiguration sowie des betroffenen PHP-, WAF-, CRS- oder Website-Konfigurationsziels und die zugehoerigen Backup-IDs. Schluessel und Anforderungswerte werden nicht protokolliert. Jeder Eintrag enthaelt den Hash des vorigen Eintrags; die Oberflaeche prueft die Kette und bietet einen JSON-Export fuer externe Archivierung.

Das Journal ist root-privat, append-only durch die Manager-Schnittstelle und auf 10 MiB begrenzt. Eine ungueltige Hashkette oder ein volles Journal blockiert neue schreibende Manager-Aktionen. Der Betreiber muss den verifizierten Export ausserhalb des Servers archivieren und das Journal kontrolliert sichern, bevor weiterer Schreibbetrieb moeglich ist. Ein automatischer externer Log-Sink ist nicht eingerichtet.

## Malware-Scan-Warteschlange

Manuelle und geplante Vollscans werden FIFO aus einer root-privaten Warteschlange gestartet. Im Malware-Scanner koennen Administratoren einzelne gehostete Domains mehrfach markieren oder alle gehosteten Domains in einem Auftrag anfordern. Ein Auftrag umfasst hoechstens 100 Domains. Der Helper prueft alle Document-Roots, dedupliziert bereits aktive oder wartende Domains und nimmt neue Jobs gemeinsam auf; passt die Auswahl nicht mehr in die Warteschlange, wird der Auftrag ohne Teilaufnahme abgelehnt. Der Plesk-Stundentask kann alle faelligen Domains einreihen; pro Domain bleiben mindestens 24 Stunden zwischen tatsaechlichen Scanstarts. Gleichzeitig laeuft immer nur ein ClamAV-Vollscan. Maximal 100 Auftraege koennen warten; bei voller Queue zeigt die Oberflaeche wartende Domains und ihr Ressourcenprofil an. Die Warteschlange kann pausiert werden: aktive Scans laufen zu Ende, waehrend neue und geplante Auftraege eingereiht bleiben. Der Worker startet den naechsten Auftrag nach Fortsetzen, Abschluss oder Fehler des vorherigen.

Manuelle Einzel- und Mehrfachscans bieten **Standard** (Nice 10, maximal 30 Minuten CPU-Zeit, 60 Minuten Wandzeit, 25 MiB pro Datei, 150 MiB ClamAV-Scanmenge, 10.000 Dateien und Rekursion 16) sowie **Niedrige Last** (Nice 19, 15 Minuten CPU-Zeit, 60 Minuten Wandzeit, 10 MiB pro Datei, 75 MiB Scanmenge, 5.000 Dateien und Rekursion 12). Zeitplaene verwenden Standard. Die ClamAV-Grenzen sind kein globales RAM-Limit des Servers. Guardian setzt kein ClamAV-\`--max-scantime\`, da ClamAV bei dieser Option eine ueberschrittene Zeit ohne Grenzwertalarm als sauber ueberspringen kann. Stattdessen begrenzen CPU- und Wandzeit den gesamten Prozess; Prozessende durch Limit und Zeitueberschreitung werden als Teilscan ausgewiesen. ClamAV meldet ueberschrittene Datei-, Scanmengen-, Rekursions- und Dateianzahlgrenzen als Scanlimit, nicht als Malware. Betroffene Berichte erhalten den Status „Teilweise geprueft“; ein unvollstaendiger Scan wird nie als sauber ausgewiesen und solche Grenztreffer lassen sich nicht quarantainisieren.

Nach einem ClamAV-Vollscan prueft Guardian ausserdem begrenzt auf Adminer-, TinyFileManager-, phpMiniAdmin-, phpLiteAdmin-, phpMyAdmin-, phpPgAdmin-, SQL-Buddy-, SQLiteManager- und phpLDAPadmin-Kandidaten. Die read-only Pruefung kombiniert bekannte PHP-Dateinamen/Pfadsegmente mit Quelltextmarkern, maximal 5000 Dateien, 10000 Dateisystemeintraege, 2 MiB je Kandidatendatei, 16 Verzeichnisebenen, zehn Sekunden und 25 Meldungen. Versionierte Verzeichnisnamen werden fuer die vier in v0.28.63 ergaenzten Tools erkannt. Symlinks und andere Dateisysteme werden nicht verfolgt; erkannte Begrenzungen erscheinen als unvollstaendig/begrenzt. Treffer sind Admin-Tool-Hinweise, keine Malware-Befunde; sie zeigen Pfad und SHA-256, aber keinen Quelltext. Guardian deaktiviert, quarantiniert oder loescht diese Dateien nie automatisch. Die Marker sind heuristisch und benoetigen Pflege bei Upstream-Aenderungen.

Die Live-Dateiwache aktualisiert ihren root-privaten Heartbeat alle zehn Sekunden; der UI-Status gilt nach 35 Sekunden ohne Heartbeat als nicht erreichbar. Bei inotify-Queue-Ueberlauf erstellt Guardian den Watch-Deskriptor neu und stellt die aktuelle Verzeichnisabdeckung wieder her. Pro Domain reiht der Monitor hoechstens drei automatische Vollscans je Stunde ein; bei laufendem Scan wird der Auftrag dedupliziert. Bis zum Abschluss des Wiederherstellungsscans wird die Abdeckung als `recovering` ausgewiesen; fehlgeschlagene Vollscans bleiben `degraded`. Ein fehlgeschlagener Vollscan-Eintrag oder Watch-Neuaufbau stoppt den Worker; der naechste Plesk-Stundentask versucht den Neustart erneut.

### Lokaler RapidScan-Cache

ClamAV-Vollscans erfassen bei vollstaendigem, begrenztem No-follow-Inventar einen root-privaten Cache fuer bis zu 16 Domains. Saubere reguläre Dateien werden bei Folgescans nur uebersprungen, wenn Geraet, Inode, Groesse, mtime, ctime, Modus, Besitzer und Linkzahl identisch sind. Der Cache ist an SHA-256 des root-eigenen ClamAV-Programms, dessen Versionsausgabe und den Metadatenstand lokaler Signaturdateien gebunden. Bei fehlenden/unsicheren Signaturen, unvollstaendigem Inventar, Pfaden, die sich nicht eindeutig als Liste darstellen lassen, oder Scannerwarnungen wird kein Cachetreffer vertraut und der Vollscan verwendet.

Geaenderte/neue Dateien werden explizit per ClamAV-Dateiliste geprueft; Dateien mit Malwarefund werden nie als sauber gecacht. Nach dem Scan inventarisiert Guardian erneut und speichert nur unveraenderte, fehlerfrei gepruefte Dateien. Der Cache wird bei Signatur-/Binary-Wechsel verworfen, auf maximal 16 Domain-Dateien und 4 MiB pro Domain begrenzt und erscheint in der Speicheranzeige. Das ist lokales inkrementelles Scannen, keine Cloud-Reputation und kein Ersatz fuer einen gelegentlichen Vollscan. Bei Datenbank-/Dateisystem-Restore Cache loeschen oder Vollscan ausfuehren.

Plesk-Pakete/Handler-Komponenten koennen je nach Betriebssystem und PHP-Version abweichen. System-PHP-Entwicklungspakete ersetzen nicht die zum Plesk-Handler gehoerigen Pakete.

Automatisierte Tests ersetzen die Plesk-Praxistests nicht. Die Tests des Betreibers finden auf einem separaten Plesk-Testserver statt. Guardian fuehrt keine pauschale Aktivierung auf vorhandenen Domains durch.

## Plesk-Firewall-Dashboard, Diagnose und IP-/Portregeln

Im Angriffe-&-Schutz-Bereich zeigt Guardian Zaehler und ein durchsuchbares Inventar von bis zu 2000 durch Plesk gemeldeten Regeln. Der Port-Tab listet zusaetzlich alle gelieferten Plesk-Portregeln read-only, einschliesslich Standarddiensten und benutzerdefinierten Plesk-Regeln. Nur Guardian-eigene Regeln sind dort ueber Sentinel verwaltbar. Plesk-Erlauben-Regeln werden als Allow/White, Sperrregeln als Deny/Black bezeichnet; dies ist keine separate Guardian-Prioritaetssteuerung. Greylist, Bot-Challenges und Cloud-Reputation werden nicht von dieser Plesk-Firewall bereitgestellt.

Die **Guardian-Moduldiagnose** ist standardmaessig deaktiviert. Der identische globale Schalter steht im Firewall-Bereich und unter **Verwaltung → Guardian-Moduldiagnose**. Bei Aktivierung protokolliert Guardian feste Aktionsnamen, Ergebniscode, Laufzeit sowie begrenzte Plesk-Firewall-CLI-Metadaten. Die root-private JSONL-Datei ist auf 256 KiB und 100 sichtbare Ereignisse begrenzt. Anfrageargumente und CLI-Standardausgaben werden nicht gespeichert; vorhandene gekuerzte Fehlerhinweise koennen weiterhin Details enthalten. Deaktivieren stoppt weitere Ereignisse, loescht das vorhandene Protokoll aber nicht.

Guardian zeigt eigene IP-Sperren und quell-IP-gebundene Portregeln, die es in der Plesk-Firewall angelegt hat. Neben eingehenden Deny-Regeln kann es einen einzelnen TCP-/UDP-Port fuer eine einzelne Quell-IP erlauben oder fuer ein begrenztes Quellnetz sperren. Jede Regel nutzt `plesk ext firewall --set-rule`; Entfernen ist nur fuer exakt gelistete Guardian-Portregeln per numerischer ID und Guardian-IP-Sperren per exakt passendem Netz moeglich. Andere Regeln werden weder veraendert noch geloescht. Plesk Firewall muss bereits aktiv sein; Guardian aktiviert sie nicht.

Unterstuetzt sind einzelne IPv4-/IPv6-Adressen und CIDR-Netze bis maximal IPv4 `/24` bzw. IPv6 `/64`. Loopback-, unspecified-, link-local- und Multicast-Netze sowie die aktuelle `REMOTE_ADDR` der Plesk-Admin-Verbindung werden abgelehnt. Weitergeleitete Proxy-Header werden nicht als Admin-IP verwendet. Ein Admin hinter Proxy/CDN muss nach dem ersten Plesk-Test die tatsaechlich ankommende Verbindung beruecksichtigen.

IP-Sperren sowie Portfreigaben und Portsperren koennen dauerhaft oder fuer 1 Stunde, 24 Stunden beziehungsweise 7 Tage angelegt werden. Die Ablaufzeit wird erst nach manueller Bestaetigung gespeichert. Der vorhandene stuendliche Plesk-Scheduler entfernt bis zu zehn abgelaufene Guardian-Regeln je Lauf; eine einzelne Entsperrung kann bis zu einer Stunde spaeter erfolgen, groessere Rueckstaende entsprechend laenger. Verbleibende Faelle werden als Incident protokolliert. Entsperrungen nutzen Plesks `--apply`/`--confirm` Ablauf. Bei offener Admin-Aenderung oder nicht lesbarer Firewall-Regelliste aendert Guardian nichts und protokolliert den Fehler; fremde Regeln werden nie entfernt.

Nach jeder Aenderung fuehrt Plesk `--apply` aus und startet sein 60-Sekunden-Rollback. Teste zuerst in einer unabhaengigen SSH- oder Plesk-Admin-Verbindung, dass Panel und erforderliche Dienste erreichbar bleiben; bestaetige erst danach im Guardian-Panel. Ohne Bestaetigung stellt Plesk die vorherige aktive Konfiguration wieder her. Eine quell-IP-Portfreigabe ueberschreibt nicht notwendigerweise globale Plesk-Systemrichtlinien oder Provider-Firewalls. Globale IP-Allowlisten, Greylisting und automatische IP-Reputation sind noch nicht enthalten.

Guardian verhindert die Deinstallation, solange eigene Port-Allow-Regeln aktiv sind. Entferne sie zuerst aus diesem Panel und bestaetige die jeweilige Aenderung nach Verbindungstest; sonst koennte das Entfernen der Ausnahme den Adminzugriff unterbrechen.

Plesk warnt vor gleichzeitig aktivem `firewalld`, weil beide Dienste dieselben Firewallregeln verwalten koennen. Guardian blockiert deshalb Aenderungen, wenn `firewalld` als aktiv erkannt wird. [Plesk Firewall: Regeln und Rollback](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-for-linux-the-plesk-firewall.72046/) · [Plesk CLI und quell-IP-gebundene Portregeln](https://support.plesk.com/hc/en-us/articles/12377519983511-How-to-manage-local-firewall-rules-using-Plesk-Firewall-in-Plesk-for-Linux)

## PHP-Handler und Snuffleupagus

Unter **PHP Runtime → Handler & Rollback** werden unterstuetzte Plesk-PHP-Handler 8.0–8.5 angezeigt. Ein Handler gilt fuer alle ihm zugeordneten Websites. Keine automatische Umschaltung von Domains auf andere Handler.

1. **Backup erstellen** speichert php.ini root-privat mit SHA-256.
2. **Modul installieren** startet einen Hintergrundauftrag. Voraussetzungen: die zum Handler passenden `phpize`/`php-config`, git, gcc, make und autoconf. Fehlende Pakete werden nicht ungefragt installiert. Der Build verwendet Snuffleupagus 0.14.0 mit festem Commit `1d8614af85a1baa52656f3adbd4684772df91288`. Build-Schritte laufen unter dem gesonderten Systembenutzer `guardian-build`; nur das fertige Modul wird als root installiert. Ein vorhandenes Modul wird nicht ueberschrieben.
3. **Simulation** oder **Blockieren** prueft Modul/Regeln und eine harmlose PHP-CLI-Probe. Guardian ergaenzt einen markierten php.ini-Block, testet FPM und laedt den gemeinsamen Plesk-FPM-Dienst sowie alle laufenden dedizierten Pools derselben Version neu. Bei Fehler wird die vorherige Konfiguration zurueckgeschrieben. Fremde Snuffleupagus-Konfigurationen werden nicht uebernommen.
4. **Rollback** verweigert das Ueberschreiben einer seit dem Seitenaufruf geaenderten Konfiguration. Vor dem Rollback wird erneut ein Recovery-Backup erstellt.

Die Policy betrifft `system`, `shell_exec`, `passthru`, `exec`, `proc_open` und `popen`. Blockieren kann legitime CMS-/Backup-Funktionen beeintraechtigen. CLI-Proben und FPM-Syntaxtests beweisen noch keine Wirksamkeit unter echten Webrequests. System-PHP, Apache-PHP und herstellerspezifische TuxCare-Handler werden nicht automatisch verwaltet. Fuer CGI-/FastCGI-Handler ohne passenden FPM-Dienst scheitert die Aktivierung und wird zurueckgenommen.

Fehlende Build-Werkzeuge werden je Handler in der Oberflaeche angezeigt. Beispiel fuer PHP 8.3 auf Debian/Ubuntu, vom Betreiber als root auszufuehren: `apt install plesk-php83-dev git gcc make autoconf`. Fuer andere Handler das passende Entwicklungs-Paket verwenden. [Plesk dokumentiert die handler-spezifischen Entwicklerpakete](https://support.plesk.com/hc/en-us/articles/12377651968023-How-to-install-uninstall-memcached-PHP-extension-for-Plesk-PHP-handlers).

Referenzen: [Snuffleupagus-Installation](https://snuffleupagus.readthedocs.io/installation.html), [Konfiguration und Simulation](https://snuffleupagus.readthedocs.io/config.html).

### Testserver-Ergebnis PHP 8.4 / 8.5

Am 5. November 2026 wurde PHP 8.5 fuer `mc.gz590.eu` und PHP 8.4 fuer 13 Websites in Simulation gesetzt. Der gemeinsame PHP-8.4-Pool und alle sechs dedizierten PHP-8.4-Pools wurden neu geladen. Die sechs Plesk-generierten Domain-Konfigurationen referenzieren die Guardian-Simulationsregel; ein doppelter `extension`-Eintrag wurde entfernt. PHP-CLI-Proben mit jeder der sechs domainbezogenen INI-Dateien bestaetigten PHP 8.4.27, geladenes Snuffleupagus und den aktiven Regelpfad. Die harmlose `shell_exec`-Probe wurde im Simulationsmodus protokolliert und ausgefuehrt.

Echte HTTPS-PHP-Proben bestaetigten die Funktion fuer `gz590.eu` und `wordpress.gz590.eu`. Vier weitere Hosts liefern 403/404/502 oder werden durch eine andere Anwendung bzw. einen Reverse Proxy bedient; dort ist der PHP-Aufruf ueber HTTP damit nicht bestaetigt. Die beteiligten FPM-Dienste blieben aktiv. Eine Simulation protokolliert Regelverletzungen und laesst sie weiterlaufen; sie blockiert keine Website-Funktionen.

## WAF und HTTP-Botlimits

Guardian verwaltet ausschliesslich `zz-guardian.conf` in einem unterstuetzten Apache-ModSecurity-Include-Verzeichnis. Es wird **ein Zielhost** verwaltet; ein neues Ziel ersetzt das bisherige Guardian-Ziel. Die Regel-IDs 9974100–9974103 sind reserviert. Bestehende Drittanbieter-Regeln werden nicht editiert.

- **Vorschau** zeigt die erzeugten Regeln ohne Installation.
- **Nur protokollieren** schreibt bei Ueberschreitung einen Logeintrag.
- **Sperren** verwendet HTTP 429 oberhalb des Limits in einem festen 60-Sekunden-IP-Fenster.
- **Deaktivieren** entfernt die aktiven Guardian-Regeln aus der eigenen Datei.
- **WAF-Rollback** stellt ein Guardian-Backup nach Fingerprint-Pruefung wieder her.

Apache muss ModSecurity v2 und `mod_unique_id` geladen haben und ein vorhandenes `SecDataDir` verwenden. Guardian prueft Syntax und tatsaechliche Einbindung, bevor Apache neu geladen wird. Die Plesk-WAF muss fuer wirksames Blockieren eingeschaltet sein. Der Domain-WAF-Modus wird ueber die dokumentierte Plesk-CLI gesetzt.

### OWASP Core Rule Set verwalten

Unter **Verwaltung → WAF und HTTP-Botlimits** kann das aktuelle OWASP CRS-v4-Minimalrelease signaturgeprueft bereitgestellt werden. Dafuer muss `gnupg` installiert sein (Debian: `apt install gnupg`). Guardian laedt ausschliesslich das offizielle Releasearchiv samt `.asc`-Signatur und akzeptiert nur den im Programm fest hinterlegten CRS-Fingerprint `36006F0E0BA167832158821138EEACA1AB8A6E72`; die HTTPS-Keydatei allein wird nicht als Vertrauensanker verwendet. Archivgroesse, Inhaltsmenge und Pfade sind begrenzt; Links und Sonderdateien werden abgelehnt.

Bereitstellen aktiviert nichts. Die separate Aktivierung bindet `crs-setup.conf` und die CRS-Regeln global in Apache ein. Sie verlangt geladenes ModSecurity v2 und `mod_unique_id`, prueft Apache-Konfiguration und aufgeloesten Include-Pfad und fuehrt erst danach einen Apache-Reload aus. Bei einem Fehler schreibt Guardian die vorherige Guardian-Include-Datei wieder zurueck. Vorhandene Guardian-Konfigurationen werden mit Fingerprint-gebundenem Backup gesichert; ein manueller Rollback stellt sie nach erneutem Syntaxcheck wieder her. Fremde gleichnamige Dateien werden nicht ueberschrieben.

Das CRS kann legitime Anfragen blockieren und seine Aktivierung ist **serverweit**. Zuerst in einer Testumgebung und mit Plesk-ModSecurity im Erkennungsmodus auswerten, insbesondere Login, APIs, Uploads, Checkout und groessere POST-Anfragen. Guardian aendert den Plesk-WAF-Modus nicht und aktiviert keine Blockierung automatisch. Ein aktives CRS muss vor der Erweiterungsdeinstallation ueber Guardian zurueckgerollt werden.

Hinter CDN/Reverse-Proxy muss die vertrauenswuerdige Real-IP-Konfiguration bereits stimmen. Guardian interpretiert keine ungeprueften Forwarded-Header. NAT-Nutzer teilen sich ein Limit. Andere Aliase als der gewaehlte Hostname, statische NGINX-Antworten und volumetrische DDoS-Angriffe koennen ausserhalb dieser Apache-Regeln liegen.

Referenzen: [Plesk Custom Rules](https://support.plesk.com/hc/en-us/articles/12388798361495-How-to-add-a-custom-rule-to-Web-Application-Firewall-ModSecurity-in-Plesk), [Plesk WAF CLI](https://support.plesk.com/hc/en-us/articles/12377452876439-How-to-manage-Web-Application-Firewall-ModSecurity-on-Plesk-server-via-CLI).

### Optional: CrowdSec AppSec

Unter **Verwaltung → WebShield · WAF-Regeln** zeigt Guardian lesend, ob der CrowdSec-Dienst aktiv ist, die AppSec-Acquisition konfiguriert ist, der Inspector auf `127.0.0.1:7422` lauscht, das Apache-Modul geladen ist und AppSec-Forwarding eingeschaltet ist. Geheimnisse aus der Bouncer-Konfiguration werden nicht ausgegeben. Das ist eine Konfigurationspruefung und kein HTTP-Wirksamkeitsnachweis.

CrowdSec AppSec kann WAF-Regeln und Browser-Challenges ueber den Apache-Bouncer bereitstellen. Vor dem Einsatz die aktuelle offizielle Anleitung und Kompatibilitaet mit Plesks Apache/ModSecurity-Aufbau pruefen, zuerst nur auf einer Testdomain aktivieren und Anmeldepfade, API, Uploads, grosse POSTs sowie Verhalten bei nicht erreichbarem AppSec testen. Guardian nimmt keine Aenderungen vor und installiert keine Dritt-Binaries. CrowdSec weist darauf hin, dass Apache-Bouncer-Release-Dateien nicht GPG-signiert sind; deren Herkunft separat bewerten. [Apache AppSec-Anleitung](https://docs.crowdsec.net/docs/appsec/quickstart/apache/), [Apache-Bouncer-Dokumentation](https://docs.crowdsec.net/u/bouncers/apache_bouncer/).

## AbuseIPDB und Turnstile

Schluessel unter **Verwaltung → Dienst-Schluessel** eingeben und Uebermittlung ausdruecklich erlauben. Die private Datei `/var/lib/guardian-lite/management/config.json` hat Modus 0600; Status und Diagnose geben keine Schluessel aus. Leere Formularfelder behalten gespeicherte Werte.

AbuseIPDB fragt nur oeffentliche IPs ueber den festen CHECK-Endpunkt ab und prueft IP sowie Score der Antwort. Ergebnisse werden eine Stunde zwischengespeichert. Keine automatischen Meldungen, Reports oder IP-Sperren. API-Limits/Verbindungsfehler erzeugen einen Fehler, keinen vermeintlich sicheren Score.

Turnstile wird pro Domain ueber einen markierten `.user.ini`-Eintrag `auto_prepend_file` eingebunden. Eine schon vorhandene Prepend-Konfiguration wird abgelehnt. Der Guard liegt ausserhalb des Document-Roots im Webspace, ist root-eigen und fuer die Website-Gruppe lesbar. Er schuetzt PHP-Anmeldepfade (`wp-login.php`, `xmlrpc.php`, `administrator/`, `login`) und verwendet:

- HTTPS und PHP-cURL;
- serverseitige Siteverify-Pruefung mit festem HTTPS-Endpunkt und ohne Redirects;
- Pruefung von `success`, Hostname und Action;
- zeitlich begrenzte, signierte Formularzustaende;
- signierte, User-Agent-gebundene `__Host-guardian_clearance`-Cookies fuer 30 Minuten, Secure/HttpOnly/SameSite=Lax.

Requests ohne gueltige Freigabe erreichen den geschuetzten PHP-Endpunkt nicht. Anmelde-POSTs werden nicht zwischengespeichert oder automatisch wiederholt. XML-RPC-Clients koennen blockiert werden. Fuer REST-/API-Ausnahmen gibt es in dieser Version keine freie Konfiguration.

Der PHP-INI-Cache kann eine Aenderung bis zu fuenf Minuten verzoegern. Nach Deaktivierung bleibt die Guard-Datei fuer ausstehende INI-Caches erhalten. Eine geaenderte `.user.ini` wird nicht automatisch zurueckgesetzt; zuerst die lokale Aenderung pruefen. Aktive Bot-Pruefungen muessen deaktiviert werden, bevor Turnstile-Schluessel/Zustimmung geaendert werden koennen. Die Turnstile-Integration ersetzt keine serverweite WAF oder statischen Bot-/DDoS-Schutz.

Referenzen: [AbuseIPDB CHECK](https://docs.abuseipdb.com/#check-endpoint), [Turnstile Siteverify](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/).

## Cronjob-Sicherheitspruefung

Unter **Malware Scanner → CMS- & Cron-Pruefung** kann ein Administrator gaengige System- und Benutzer-Cronpfade manuell pruefen lassen. Die festen Quellen umfassen `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.*`, `/etc/cron.d`, `/var/spool/cron` und `/var/spool/cron/crontabs` fuer gaengige Debian-/Ubuntu- und RHEL-/AlmaLinux-Layouts. Der read-only Check sucht nach deutlichen Mustern und prueft sicher gelesene Dateien zusaetzlich mit lokalen ClamAV-Signaturen, sofern ClamAV installiert ist. Fuer den Signaturscan kopiert Guardian die begrenzten Inhalte in ein privates temporaeres Verzeichnis (maximal 4 MiB insgesamt und 45 Sekunden); der Pfad und Signaturname erscheinen im Bericht. Treffer erscheinen auch im Incident-Verlauf. Bei heuristischen Treffern werden nur Datei, Zeilennummer und Regelkennung gezeigt, nicht der Befehlstext. Guardian deaktiviert oder loescht keine Cronjobs.

Auch ClamAV ist nur ein lokaler Signaturnachweis und kein Malware-Vollscan oder Ersatz fuer proprietaere Cron-Erkennung. Ein sauberer Bericht beweist nicht, dass alle Cronjobs harmlos sind. Ungewoehnlich grosse Dateien, Symlinks und nicht lesbare Quellen werden ausgelassen; das Ergebnis markiert eine unvollstaendige Pruefung. Fehlt ClamAV, bleibt die Heuristikpruefung verfuegbar und der Signaturstatus wird als nicht ausgefuehrt angezeigt.

## Globale Malware-Ignore-Liste

Unter **Malware Scanner → Ignore List** kann ein Administrator einen geprueften SHA-256-Inhalt domainuebergreifend ignorieren. Der Dateiinhalt wird weiterhin von ClamAV gescannt und Treffer bleiben im Bericht sichtbar; Guardian unterdrueckt aber Malwarewarnung und automatische Reparatur fuer genau diesen Hash auf allen gehosteten Domains. Eine globale Ausnahme kann echte Malware auf mehreren Websites verdecken. Globale Hashes sind auf 2.000 Eintraege begrenzt und koennen einzeln entfernt werden.

## WordPress-Core-Pruefsummen

Im Verwaltungstab kann der Administrator die Core-Dateien einer gehosteten WordPress-Domain pruefen. Guardian verlangt `wp-load.php` und `wp-includes/version.php`, ruft eine root-eigene WP-CLI-Binary mit `core verify-checksums` und `--skip-plugins --skip-themes --skip-packages` auf und startet sie mit der Website-UID. Projekt-/Benutzerkonfigurationen werden durch ein isoliertes Home und Arbeitsverzeichnis umgangen. Die Netzwerkpruefung verwendet WP-CLI-Standardverhalten mit TLS-Pruefung; `--insecure` wird nicht gesetzt.

Das Core-Ergebnis meldet erkannte Dateiabweichungen mit Pfad und Regelkennung, speichert einen Bericht und erzeugt einen Incident bei Abweichungen. Dateien werden nicht geaendert. WordPress.org-Core-Pruefsummen verwenden laut WP-CLI MD5-Pruefwerte ueber HTTPS und sind kein signierter Paketnachweis.

Eine zweite Aktion prueft Plugins mit `wp plugin verify-checksums --all`. WordPress.org-Plugins mit vorhandenen Checksums werden verglichen. Plugins ohne oeffentliche Checksums (typischerweise kommerzielle/eigene Plugins) werden separat aufgefuehrt und ergeben den Status **partial**, nicht **verified**. Themes, Must-Use-Plugins, eigene Dateien und automatische Reparatur bleiben unberuecksichtigt. Die Pruefung beweist daher nicht, dass die gesamte Website frei von Malware ist. [WP-CLI-Pluginpruefung](https://developer.wordpress.org/cli/commands/plugin/verify-checksums/)

## Joomla-Core-Teilpruefsummen

Die manuelle Aktion **Joomla-Core pruefen** liest die Version aus `administrator/manifests/files/joomla.xml` und vergleicht versionierte PHP-, JavaScript- und INI-Dateien mit einer SHA-256-Liste von [Akeeba Panopticon](https://getpanopticon.com/checksums/index.html). Die Liste wird bei jeder Pruefung per HTTPS geladen; dadurch wird die installierte Joomla-Version an den Anbieter uebermittelt. Akeeba leitet diese Hashlisten aus den offiziellen Joomla-Vollpaketen ab, ist aber keine Joomla-Projektquelle und signiert die Listen nicht.

Der Bericht bleibt immer **partial**, selbst wenn alle gelisteten Dateien passen: andere Dateitypen, Erweiterungen, Themes und angepasste Dateien sind nicht abgedeckt. Fehlende oder abweichende gelistete Dateien erzeugen einen Incident. Symlinks, Sonderdateien, unlesbare Dateien und Dateien ueber 64 MiB machen den Bericht unvollstaendig. Guardian aendert oder repariert keine Dateien. [Format und Abdeckung der Hashquelle](https://getpanopticon.com/checksums/index.html)

### WordPress-Datenbankindikatoren

Die manuelle Aktion `WordPress-Datenbank pruefen` scannt `posts`, `postmeta`, `options` sowie vorhandene Kommentar-Tabellen. Sie verwendet WP-CLI `db prefix`, `db tables` und ausschliesslich begrenzte `SELECT`-Abfragen mit SQL-Identifiern aus einer festen Allowlist. Ausgefuehrt wird WP-CLI mit der Website-UID/GID, isoliertem HOME und ohne Plugins/Themes. Guardian erfasst nur Tabellenname, numerische Zeilen-ID, Spalte und feste Regelkennung; SQL-Inhalte, Zugangsdaten und Datenbankwerte werden nicht in Berichte geschrieben. Abfragen sind auf 101 Zeilen je Tabelle, 2 MiB Ausgabe und insgesamt 5 Minuten begrenzt.

Die separate Aktion `CMS-Datenbank mit ClamAV pruefen` erkennt WordPress, Joomla oder Magento im Plesk-Document-Root. WordPress nutzt `wp db export -`; Joomla/Magento lesen nur statische Werte aus `configuration.php` beziehungsweise `app/etc/env.php` und starten `mysqldump`/`mariadb-dump` als Website-UID/GID. PHP-Konfigurationen werden nie ausgefuehrt; dynamische Werte, mehrdeutige CMS-Roots und andere Datenbanktreiber werden abgelehnt. Joomla/Magento-Zugangsdaten stehen waehrend des Exports in einer kurzlebigen 0600-Clientdatei in einem privaten Temp-Verzeichnis, nie in Prozessargumenten oder Berichten. In allen Faellen fliesst der Export direkt in einen verifizierten ClamAV-Prozess. Es entsteht keine SQL-Dumpdatei. Export und Scanner sind auf 512 MiB, 5 Minuten und begrenzte Prozess-CPU beschraenkt. Fehlgeschlagener Export, Scannerfehler, Ausgabe-/Datenlimit und Timeout werden nie als sauber gewertet. Berichte enthalten nur CMS, byte-Anzahl und bis zu 100 erlaubte ClamAV-Signaturnamen, keine SQL-Werte. Es wird nichts bereinigt oder veraendert. Der Scan nutzt lokale ClamAV-Signaturen und ersetzt nicht proprietaere Datenbank-Signaturen; grosse Datenbanken muessen separat geprueft werden, wenn das Limit erreicht wird.

Referenzen: [WP-CLI `db export -` schreibt den Dump auf stdout](https://developer.wordpress.org/cli/commands/db/export/); [ClamAV akzeptiert `-` als Scan-Eingabe und begrenzt Dateigroesse/Scanumfang](https://docs.clamav.net/manual/Usage/Scanning.html).

Die Heuristik sucht bekannte Kombinationen aus Kodierung/Verschleierung und dynamischer Ausfuehrung. Treffer sind manuell zu untersuchende Kandidaten, keine Malware-Klassifikation; falsch-positive und falsch-negative Ergebnisse sind moeglich. Fehlende Pflichttabellen, Abfragefehler und Grenzwerte ergeben einen Teilstatus. Das ist weder ein kommerzieller Datenbank-Scanner noch ClamAV-Ersatz. Es gibt keine Datenbankbereinigung, kein Backup und keinen Rollback. [WP-CLI Datenbankabfragen](https://developer.wordpress.org/cli/commands/db/query/) · [Tabellenauflistung](https://developer.wordpress.org/cli/commands/db/tables/)

## Malware-Ignore-Liste

Im Verwaltungstab kann ein Administrator den exakten SHA-256-Inhalt eines ClamAV-Funds fuer die ausgewaehlte Domain markieren. Die Datei wird bei spaeteren Vollscans und Live-Wachen weiterhin geprueft und bleibt im Bericht sichtbar; Guardian unterdrueckt nur Malwarewarnungen und automatische Baseline-Reparatur fuer genau diesen Inhalt. Ein Hash auf einer Domain wirkt nicht fuer andere Domains. Maximal 500 Eintraege je Domain und 2000 insgesamt. Nach manueller Pruefung kann der Eintrag entfernt werden. Alte Berichte werden nicht nachtraeglich umgeschrieben.

Die Ignore-Liste kann eine echte Infektion verbergen, wenn ein Administrator den Fund falsch bewertet. Sie ist keine Bereinigung und kein sauberer Baseline-Nachweis.

## Good-File-Reparatur

Die Vertrauensquelle ist eine vom Administrator als sauber freigegebene Website, **kein** signiertes Herstellerpaket. ClamAV allein kann die saubere Herkunft nicht beweisen.

1. Saubere Testwebsite aus bekannter Quelle bereitstellen und fehlerfreien Guardian-Vollscan ohne Funde ausfuehren.
2. Innerhalb einer Stunde eine Baseline erstellen und die saubere Herkunft bestaetigen.
3. Guardian speichert PHP-/Konfigurationsdateien root-privat mit SHA-256, Domain-/UID-/Document-Root-Zuordnung. Limits: 2 MiB pro Datei, 5000 Dateien, 64 MiB insgesamt, 20 aufbewahrte Baselines und mindestens 128 MiB freier Speicher. Dateien mit unpassenden Besitzern, Symlinks oder Aenderungen waehrend der Aufnahme werden abgelehnt.
4. Automatische Reparatur separat pro Domain aktivieren. Sie arbeitet **nach abgeschlossenen Vollscans**, nicht unmittelbar auf Live-Dateiwache-Ereignissen.
5. Nur passende, unveraenderte Malwarefunde mit bekanntem Baseline-Pfad werden ersetzt. Das Original bleibt in Quarantaene. Neue/unbekannte Dateien werden nicht automatisch geloescht.
6. Manuelle Reparatur und Rollback stehen beim gewaehlten Scanbericht im Verwaltungstab zur Verfuegung. Rollback verweigert inzwischen geaenderte reparierte Dateien und tauscht das Original atomar zurueck. Dadurch kann Malware erneut aktiv werden.

Nach CMS-Updates eine neue saubere Baseline erstellen. Eine neue Baseline deaktiviert vorher aktivierte automatische Reparaturen. Baselines sind durch private root-Rechte und Digests geschuetzt, nicht durch WORM-Speicher oder eine externe Signatur. Bei gleichzeitig schreibenden Websites bleiben Race-Conditions moeglich; abgelehnte Vorgaenge und erhaltene Quarantaene-Journale manuell pruefen. Ein voller Website-/Datenbank-Rollback ist nicht enthalten.

## Diagnose und Testreihenfolge in Plesk

1. ZIP installieren/aktualisieren und Guardian als direkter Administrator oeffnen. **Verwaltung → Diagnose** muss ohne Helferfehler laden.
2. Fuer eine Testdomain **Diagnose ausfuehren**. Optional HTTPS-PHP-Probe aktivieren: Guardian legt kurz eine zufaellig benannte PHP-Datei an, ruft sie mit TLS-Pruefung ab und entfernt sie im Abschlussblock. Der Bericht prueft PHP-Version, geladenes Snuffleupagus, PHP-cURL und Prepend-Anzeige. Abstuerze/harte Prozessabbrueche koennen eine Testdatei zuruecklassen; sie enthaelt keine Geheimnisse.
3. **Letztes Diagnoseergebnis als JSON herunterladen** und zur Auswertung weitergeben. Der Export enthaelt Domainnamen und Betriebsstatus, keine API-Schluessel oder vollstaendigen Konfigurationen.
4. PHP-Backup → Installation → Simulation → echte Website-Requests → Blockieren → legitime Requests/absichtlich blockierte harmlose Testfunktion → Rollback testen.
5. WAF-Vorschau → Nur protokollieren → Logs/HTTP pruefen → niedrigen Testschwellwert setzen → HTTP 429 pruefen → Deaktivieren/Rollback.
6. AbuseIPDB-Abfrage mit eigenem Key pruefen. Turnstile fuer einen passend konfigurierten Testhost aktivieren, INI-Cache abwarten, Anmeldung ohne Cookie/mit gueltiger Challenge/mit manipuliertem Cookie testen und wieder deaktivieren.
7. Baseline einer sauberen Testwebsite erstellen, eine Testdatei gezielt mit einer ClamAV-Testsignatur veraendern und Vollscan ausfuehren. Nur auf der Testdomain Reparatur, unbekannten Dateipfad und Rollback pruefen.
8. Deinstallation pruefen: Guardian deaktiviert seine aktiven Policies und Dateiwachen. Falls fremde Aenderungen eine sichere Ruecknahme verhindern, wird die Deinstallation mit Fehler abgebrochen. Backups, Quarantaene, installierte Module und Build-Benutzer bleiben fuer Wiederherstellung erhalten.

Automatisierte CI prueft bislang Python-/PHP-Logik, lokale PHP-HTTP-Requests und echte ModSecurity-HTTP-Limits in einem isolierten Apache. Echte Plesk-Handler, Dienstnamen, Include-Pfade und externe Dienste mit Kundenschluesseln bleiben Gegenstand der obigen Betreiberpruefung.
