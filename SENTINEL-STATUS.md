# Sentinel Security: Liefer- und Pruefstatus 0.28.69

Stand: 9. Dezember 2026. Dieses Paket ist ein Entwicklungsstand der vorhandenen
Plesk-Erweiterung `guardian-lite`. Der gesamte Entwicklungsauftrag mit zwoelf
vollstaendigen Modulen ist noch nicht abgeschlossen. Eine Produktionsfreigabe
auf Ubuntu 24.04 oder Debian mit Plesk wurde in dieser Sitzung nicht nachgewiesen.

## Bestandsaufnahme und Zuordnung

[ARCHITEKTUR.md](ARCHITEKTUR.md) dokumentiert die Komponenten,
Vertrauensgrenzen und alle zwoelf Module mit konkreten Luecken. Die
Bestandsaufnahme wurde auf Basis von v0.28.55 erstellt und fuer v0.28.69
aktualisiert.
Die Erweiterung nutzt weiterhin denselben Plesk-Controller, dieselbe Extension-ID,
dieselben Datenverzeichnisse sowie die vorhandenen React-/TypeScript- und
serverseitigen Ansichten. Dieses Update fuehrt keine Datenmigration durch.

## In 0.28.69 ergaenzt

- Standard- und Niedrige-Last-Ressourcenprofile fuer Malware-Scans mit sichtbaren CPU-, Wandzeit-, Dateigroessen-, Gesamtmengen-, Dateianzahl- und Rekursionslimits; Zeitabbrueche kennzeichnen den Scan als unvollstaendig.
- Root-private, fail-closed Warteschlangensteuerung zum Pausieren/Fortsetzen; aktive Scans werden nicht beendet, aufgenommene Jobs bleiben FIFO eingereiht.
- ClamAV-Limitmeldungen und unvollstaendige Scans werden getrennt von Malwarefunden als `partial` angezeigt und nicht als sauber bewertet.
- Isolierte Linux-Gesamtsuite auf Debian 13 / Plesk: 260 Tests in 37,3 Sekunden, 0 Fehler, 1 uebersprungen; drei PHP-Smoke-Tests, PHP-Syntaxpruefungen und TypeScript-/Vite-Produktionsbuild bestanden.
- Das v0.28.69-Paket wurde mit dem Release-Builder gebaut; der SHA-256-Abgleich beim Upload auf `server.gz590.eu` stimmte ueberein. Plesk Obsidian 18.0.82 / Debian 13 meldet nach Installation v0.28.69 in der installierten `meta.xml`.
- Die ModSecurity-Liveabfrage meldete `[waf-rule-engine] on`; Installation und Pruefung haben keine Firewallregeln, Scanauftraege oder Dienstkonfigurationen geaendert. Der offene Edge-Tab zeigte waehrend der Sichtpruefung nur `fail2ban.log`; eine visuelle Abnahme der Guardian-Seite steht daher noch aus.

## In 0.28.68 ergaenzt

- Mehrfachauswahl oder alle gehosteten Domains fuer einen globalen manuellen Scanauftrag; maximal 100 Domain-Ziele.
- Alle Plesk-Document-Roots werden vorab geprueft. Queue-Aufnahme erfolgt atomar unter dem Queue-Lock, dedupliziert bereits aktive/wartende Domains und lehnt volle Warteschlangen ohne Teilaufnahme ab.
- Ein Fehler beim Erstellen oder Initialisieren einer Jobdatei entfernt die zum Auftrag gehoerenden Teildateien; der neue Fehlerpfad ist durch einen gezielten Regressionstest abgedeckt.
- Debian-13/Plesk-Umgebung: isolierte Linux-Gesamtsuite 255 Tests, 0 Fehler, 1 uebersprungen; einschliesslich Queue-Fehlerpfad und UI-Vertrag.
- Drei PHP-Smoke-Tests, PHP-Syntaxpruefungen fuer Controller, Skripte und serverseitige Ansichten sowie TypeScript-/Vite-Produktionsbuild bestanden.
- Paket mit Versionspruefung gebaut, dessen SHA-256 auf dem Testserver abgeglichen und v0.28.68 auf Plesk Obsidian 18.0.82 / Debian 13 installiert; die installierte `meta.xml` bestaetigt v0.28.68.
- Read-only Live-Abfrage bestaetigt ModSecurity `[waf-rule-engine] on`. Bei der Installation wurden keine Scanauftraege, Firewallregeln oder Dienstkonfigurationen geaendert.
- Der erneute visuelle Plesk-Abgleich fuer die neue Mehrfachauswahl steht noch aus.

## In 0.28.67 ergaenzt

- Scanplanung pro Domain mit festen Intervallen von 24 Stunden, 7 Tagen oder 30 Tagen; bestehende Eintraege ohne Intervall bleiben taeglich aktiv.
- UI kann aktive Intervalle speichern und Planungen deaktivieren. Der stuendliche Plesk-Task behaelt FIFO-Queue, Queue-Grenze 100 und serielle Worker bei.
- TypeScript-/Vite-Produktionsbuild erfolgreich. Isolierte Linux-Gesamtsuite auf Debian 13 / Plesk: 249 Tests, 0 Fehler, 1 uebersprungen; drei PHP-Smoke-Tests und alle PHP-Syntaxpruefungen bestanden.
- Alte Tagesplanungen und Wochenintervall-Faelligkeit sind in Regressionstests abgedeckt. Das 30-Tage-Intervall und Speichern/Deaktivieren sind durch Helper-, Controller- und UI-Vertragstests geprueft.
- Plesk-Testserver `server.gz590.eu` (Obsidian 18.0.82, Debian 13) wurde nach erfolgreichem SHA-256-Abgleich von v0.28.66 auf v0.28.67 aktualisiert; `meta.xml` bestaetigt v0.28.67. Es wurden keine Scanplanungen, Firewallregeln oder Dienstkonfigurationen geaendert.

## In 0.28.66 ergaenzt

- Portfreigaben und Portsperren koennen dauerhaft oder fuer 1h/24h/7d angelegt werden; Ablaufmetadaten entstehen erst nach Plesk-Bestaetigung, der Stundentask entfernt nur verifizierte Guardian-Portregel-IDs.
- Behebt die Anzeige „Modus unbekannt“: Plesks Abschnittsausgabe `[waf-rule-engine]` mit `on`, `off` oder `DetectionOnly` in der Folgezeile wird jetzt korrekt gelesen.
- TypeScript-/Vite-Produktionsbuild erfolgreich. Isolierte Linux-Gesamtsuite: 247 Tests, 0 Fehler, 1 uebersprungen; drei PHP-Smoke-Tests und alle PHP-Syntaxpruefungen bestanden.
- Plesk-Testserver `server.gz590.eu` (Obsidian 18.0.82, Debian 13): finales v0.28.66-Paket nach SHA-256-Pruefung installiert; `server_pref --show-web-app-firewall` meldet `on`. Keine Firewallregeln wurden veraendert, daher bleibt die TTL-Wirkung im Plesk-Kernelpfad live unverifiziert.

## In 0.28.65 ergaenzt

- Baseline-Inventar zeigt jetzt den sauberen Quellscan, ob die Adminfreigabe aus der gespeicherten Herkunft bestaetigt ist, und bei reparierten Dateien die konkrete Baseline-ID samt SHA-256 des eingespielten Good-Files.
- Erweitert die read-only Crondatei-Auswahl um `/etc/anacrontab`; weitere Distributionstests bleiben offen.
- TypeScript-/Vite-Produktionsbuild erfolgreich. Isolierte Linux-Gesamtsuite auf Debian/Plesk: 244 Tests, 0 Fehler, 1 uebersprungen; drei PHP-Smoke-Tests und alle PHP-Syntaxpruefungen bestanden.
- Plesk-Testserver `server.gz590.eu` (Obsidian 18.0.82): Upgrade von v0.28.64 auf v0.28.65 nach SHA-256-Pruefung erfolgreich. Dashboard und Baseline-Ansicht geladen; mangels vorhandener Baselines keine Website-Datei oder Baseline erstellt.

## In 0.28.64 ergaenzt

- Plesk Monitoring im offenen Plesk-Tab als Referenz geprueft: Guardian nutzt nun ebenfalls eine horizontale Modulnavigation mit aktiver Unterstreichung und kompakten Dropdown-Menues.
- Entfernt die wiederholte Ueberschrift „Sentinel Security“ aus dem Dashboard-Inhalt; der Innenbereich heisst jetzt „Systemstatus“.
- CSS-Grid ordnet Navigation, Titel, Modulinhalt und Fussbereich in Plesks Inhaltsbreite ein; auf kleinen Fenstern umbrechen Tabs ohne abgeschnittene Menues.
- Paket- und UI-Version sowie Cache-Abfrageparameter auf v0.28.64 synchronisiert.
- Plesk-Testserver `server.gz590.eu` (Obsidian 18.0.82): Upgrade von v0.28.63 auf v0.28.64 erfolgreich. Dashboard, Ereignisansicht und Dropdown wurden live geprueft; der offene Tab steht wieder auf dem Dashboard.
- Das Testserver-ZIP entsprach beim Upload dem lokal gebauten Paket (SHA-256-Pruefung bestanden). TypeScript- und Vite-Produktionsbuild erfolgreich.

## In 0.28.63 ergaenzt

- Erweitert die read-only Admin-Tool-Suche um phpPgAdmin, SQL Buddy, SQLiteManager und phpLDAPadmin mit versionierten Installationspfaden.
- Positive und negative Fixtures belegen die Pfad-/Quellmarkerbindung; Groessen-, Laufzeit- und Ergebnisgrenzen bleiben aktiv.
- Gesamte Python-Test-Suite im isolierten transienten systemd-Service auf Debian 13.8 / Plesk 18.0.82.5: 242 Tests, einer uebersprungen; drei PHP-Smoke-Tests und PHP-Syntaxpruefungen bestanden.
- Testserver erfolgreich von v0.28.62 auf v0.28.63 aktualisiert; Plesk-Ansicht nach dem Upgrade erneut geladen und visuell geprueft.

## In 0.28.62 ergaenzt und geprueft

- Verwendet fuer die Modulnavigation Plesks helle Flaechenfarben statt des dunklen globalen Seitenleisten-Tokens; aktive Eintraege erhalten den dezenten Plesk-Akzent.
- Richtet Dashboard-Karten und Zeitraum-Schaltflaechen an Plesks Oberflaechenstil aus. Die Status- und Geodatenkarten wechseln anhand der realen Inhaltsbreite in eine Spalte.
- Plesk Obsidian 18.0.82.5 auf Debian 13.8: Upgrade von v0.28.61 auf v0.28.62 erfolgreich; der offene Plesk-Tab zeigt danach lesbare Modulnavigation und sauber gestapelte Dashboard-Karten.
- Gesamte Python-Test-Suite im isolierten transienten systemd-Service: 242 Tests, ein Test uebersprungen; drei PHP-Smoke-Tests und PHP-Syntaxpruefungen bestanden.

## In 0.28.61 ergaenzt

- Fuehrt eine zusaetzliche 128-MiB-Baseline-Quote je Domain ein und zeigt Belegung sowie Restquote im Speicherbereich.
- Gesamte Python-Test-Suite auf Debian 13.8 / Plesk 18.0.82.5 im transienten systemd-Sandboxlauf: 241 Tests, einer uebersprungen; isolierter `/var/lib`-Mount und getrenntes Netzwerk, keine Extension-Installation.
- PHP-Syntaxpruefungen fuer Controller und beide PHTML-Ansichten sowie `php_management_smoke.php` im selben Sandboxrahmen bestanden.
- Der vorherige Bericht hielt den Testserver noch auf v0.28.55. Eine erneute direkte Abfrage vor dem v0.28.62-Upgrade ergab tatsaechlich v0.28.61; der fruehere Stand war somit ueberholt.

## In 0.28.60 ergaenzt

- CMS-spezifische feste Turnstile-Profile fuer WordPress, Joomla und allgemeine Login-Pfade; API-Ausnahmen bleiben sichtbar und werden getestet.
- Inotify-Ueberlaufzeiten ueberleben Worker-Neustarts. Nach drei Ereignissen pro Stunde bleibt die Dateiwache eingeschraenkt, bis sie manuell aus- und wieder eingeschaltet wird.
- Gesamte Python-Test-Suite auf Debian 13.8 / Plesk 18.0.82.5 im transienten systemd-Sandboxlauf: 236 Tests bestanden, einer uebersprungen. Das Modul wurde nicht installiert; Systemdateien sind schreibgeschuetzt, `/var/lib` war ein isolierter Test-Mount und das Netzwerk getrennt.
- PHP-Syntaxpruefungen fuer Controller und beide PHTML-Ansichten sowie `php_management_smoke.php` bestanden. Version 0.28.60 ist auf dem Testserver nicht installiert; Live-Plesk-UI und installierte Upgrade-Wirkung sind nicht bestaetigt.

## In 0.28.59 erweitert

- Fuehrt die inotify-Wiederherstellung nach Queue-Ueberlauf ein; Persistenz des Stundenlimits und das Verhalten bei Worker-Neustarts wurden in der 0.28.60-Gesamtsuite mitgeprueft.

## In 0.28.58 ergaenzt

- Admin-Tool-Kandidatenliste um phpMiniAdmin, phpLiteAdmin und phpMyAdmin erweitert. Pfad-/Dateinamenmarker werden mit Textmarkern kombiniert; die Pruefung bleibt read-only und bounded.
- Die Erweiterung blieb auf dem Testserver bei 0.28.55; Admin-Tool-Erkennung wurde danach im isolierten Gesamt-Testlauf fuer 0.28.60 abgedeckt.

## In 0.28.57 ergaenzt

- Manager-Schreibaktionen erfassen Akteur, Ergebnis, Backup-IDs und Vorher-/Nachher-Fingerprints in einem root-privaten, hashverketteten JSONL-Journal. Beschädigung oder 10-MiB-Grenze blockiert weitere Manager-Schreibaktionen; ein verifizierter JSON-Export ist verfuegbar.
- Management-Regressionssuite auf `server.gz590.eu` in einem temporaeren Verzeichnis: 61 Tests bestanden. Keine Installation oder Aenderung der laufenden Plesk-Erweiterung.
- Die installierte Testserver-Version wurde vor dem Test als 0.28.55 bestaetigt. Der aktuelle 0.28.57-Stand ist dort nicht installiert; Plesk-UI- und End-to-End-Wirkung des neuen Journalpanels sind nicht bestaetigt.

## In 0.28.56 ergaenzt

- Ergaenzt eine manuelle, read-only Joomla-Core-Teilpruefung anhand einer
  versionierten Akeeba-Panopticon-SHA-256-Liste fuer PHP-, JavaScript- und
  INI-Dateien. Die Quelle ist ein Drittanbieter und nicht signiert.
- Die Joomla-Version wird fuer den Hashlistenabruf ueber HTTPS an Akeeba
  uebermittelt. Fehlende/abweichende Dateien erzeugen einen Incident; Guardian
  repariert oder veraendert keine Dateien.
- Diese Funktion war auf dem Plesk-Testserver nicht installiert; die
  damalige installierte Version war 0.28.55.
- Der Release-Builder erstellt `guardian-lite-0.28.56.zip` und weist abweichende
  Versionen zwischen Metadaten, Changelog, UI und Dokumentation zurueck.
- Die Oberflaeche verwendet Plesk-Farbvariablen, native Abstaende und kompakte
  Formular-/Panelstile. Ein eigenes Dunkelmodus-Menue wurde entfernt; die
  Darstellung folgt dem Plesk-Farbmodus. Visuell noch nicht in einer
  angemeldeten Plesk-Ansicht verifiziert.
- Isolierte Backend-Tests auf Debian 13.8 / Plesk 18.0.82.5: 227 Python-Tests,
  226 bestanden, ein Test uebersprungen; alle drei PHP-Smokes und die
  PHP-/PHTML-Syntaxpruefungen bestanden. Ausgefuehrt in einer transienten
  systemd-Sandbox mit privatem Netzwerk sowie isoliertem `/var`, `/run` und
  `/tmp`; keine Extension-Installation, Dienst-Neuladung oder Firewall-Aktion.
- Nach der anschliessenden Plesk-UI-Angleichung bestanden TypeScript- und
  Produktionsbuild sowie Release-Builder; die Python-/PHP-Tests wurden nach
  diesen UI- und Titelanpassungen nicht erneut ausgefuehrt.
- Der echte Akeeba-Endpunkt lieferte fuer Joomla 5.4.12 eine gueltige
  SHA-256-Liste mit 8.363 Pfaden. Die neue Pruefung wurde nicht gegen eine
  installierte Joomla-Testwebsite ausgefuehrt.

## In 0.28.55 ergaenzt

- Die Firewall-Tabelle zeigt jetzt die jeweilige Plesk-ID. Dadurch lassen sich
  gleich aussehende Zeilen gezielt im Plesk-Firewall-Modul nachsehen.
- Der Duplikatvergleich beruecksichtigt Regelname und alle weiteren sichtbaren
  Felder; nur unterschiedliche IDs werden als verschiedene Eintraege
  behandelt. Automatische Aenderungen bleiben ausgeschlossen.
- Tests pruefen identische angezeigte Regeln, abweichende Quellen und Namen;
  UI-/Navigations-/Pakettests, TypeScript-Build und PHP-Smokes sind bestanden.

## In 0.28.54 ergaenzt

- Die read-only Plesk-Regelliste meldet zusaetzliche Eintraege mit exakt
  gleichen sichtbaren Merkmalen (Aktion, Richtung, Klasse, Quelle, Port) und
  unterschiedlichen Plesk-IDs. Das ist ein manuell zu pruefender Hinweis,
  keine automatische Bereinigung und keine Aussage ueber nicht sichtbare
  Plesk-Felder.
- Die aktuell geteilte Plesk-Ansicht zeigte die Firewall als aktiv und lesbar,
  25 Regeln sowie eine erlaubende SSH-Regel fuer 22/tcp. Zwei benutzerdefinierte
  Eintraege zeigten identische sichtbare Felder fuer 8123/tcp. Die Ansicht
  beweist keine externe Erreichbarkeit von SSH; es wurde nichts geaendert.
- Ein Helper-Test bestaetigt die Erkennung gleicher sichtbarer Regelmerkmale
  und schliesst Eintraege mit abweichender Quelle/Klasse aus; 30 gezielte
  UI-/Navigations-/Pakettests, TypeScript-Build und PHP-Smokes sind bestanden.

## In 0.28.53 ergaenzt

- Globale Fail2Ban-Defaults fuer `MaxRetry`, `FindTime` und `BanTime` in
  `[DEFAULT]`, mit Plesk-Admin-/CSRF-Schutz, Eingabe- und
  Konfigurations-Fingerprint-Pruefung.
- Vor jeder Aenderung wird die Guardian-Override-Datei gesichert. Bestehende
  Jail-spezifische Abschnitte bleiben beim Setzen und Wiederherstellen erhalten.
- Anwenden und Wiederherstellen fuehren `fail2ban-client -t`, einen vollstaendigen
  Fail2Ban-Reload und unabhaengige Laufzeitpruefungen aus. Fehler loesen ein
  Rueckschreiben der vorherigen Konfiguration aus; ein fehlgeschlagenes
  Rollback wird explizit gemeldet.
- Die UI warnt vor dem vollstaendigen Reload und zeigt die Grenzen der
  Fail2Ban-CLI bei der Erkennung von `[DEFAULT]`-Vererbung. Der Helper prueft
  effektive Werte pro aktivem Jail, kann aber die Herkunft nicht beweisen.
- Gezielte Fail2Ban-Helper-Tests (14), UI-/Navigations-Tests (29),
  TypeScript-/Produktionsbuild und PHP-Smoke-Tests bestanden lokal. Kein
  Live-Reload, keine Installation und kein Firewall-Apply auf dem Plesk-Server.

## In 0.28.52 ergaenzt

- Der Compose-Erstellungs- und YAML-Editor markiert moegliche Klartextwerte
  anhand typischer Passwort-, Token-, Secret-, API-Key- und Credential-
  Variablennamen. Die Warnung gibt keine Werte aus und verhindert weder
  Speicherung noch Nutzung eines Secrets.
- Administratoren muessen erkannte Zugangsdaten rotieren und gespeicherte
  Compose-Backups beruecksichtigen. Docker Secrets oder root-private
  Umgebungsdateien sind vorzuziehen, sofern die Anwendung diese unterstuetzt.
- TypeScript-/Produktionsbuild und gezielte UI-/Versions-/Paketpruefungen
  bestanden. Die Warnung wurde nicht auf dem Plesk-Server installiert.

## In 0.28.51 ergaenzt

- Neuer Docker-Menuepunkt mit Serverinventar fuer bis zu 100 Container und
  Docker-Compose-Projekte. Docker/Compose werden nur gelesen, wenn die CLI,
  Daemon und Compose v2 verfuegbar sind; Guardian installiert/aktiviert Docker
  nicht.
- Container koennen gestartet, gestoppt, neu gestartet, geloggt und hinsichtlich
  CPU, RAM und Neustartregel angepasst werden. Neue Standalone-Container
  unterstuetzen ein Image, Ressourcenlimits, eine Portbindung und optionale
  benannte Volumes; Host-Verzeichnisse, Docker-Socket und privilegierte
  Optionen sind fuer diese Funktion nicht freigegeben.
- Compose-Dateien root-eigener Projekte in root-verwalteten Verzeichnissen
  lassen sich bearbeiten, mit Compose validieren, vor Aenderungen sichern und
  aus Backups wiederherstellen. Speichern startet keine Dienste; `up` ist eine
  separate bestaetigungspflichtige Aktion. Compose-YAML kann dennoch
  Hostrechte vermitteln und muss vor dem Anwenden geprueft werden.
- Container-Loeschen erfordert einen gestoppten Container und behaelt Images
  sowie Volumes. Compose-Down entfernt Container/Netze, aber keine Volumes oder
  Images. Nur von Sentinel erstellte Compose-Projekte koennen auch mit ihrer
  YAML-Datei geloescht werden; ein root-privates Backup bleibt erhalten.
- Aenderungen sind Plesk-Admin-/CSRF-geschuetzt und laufen ueber einen festen
  argumentbasierten Helper. Es gibt keinen `docker exec`-Endpunkt. Aktionen
  werden ohne Konfigurationsinhalte, Umgebungsvariablen oder Zugangsdaten in
  einem begrenzten root-privaten Docker-Audit protokolliert.
- TypeScript-/Produktionsbuild, gezielte Docker-Helper-Tests, PHP-Smokes und
  Release-Paketpruefung bestanden. Docker-Livebetrieb sowie Update/Installation
  auf dem Plesk-Server wurden nicht getestet.

## In 0.28.50 ergaenzt

- Der Port-Tab zeigt jetzt alle von Plesk gelieferten Datensaetze mit Portangaben
  read-only, einschliesslich Plesk-Standarddiensten und benutzerdefinierten
  Plesk-Regeln. Guardian-eigene Portregeln bleiben in einem separaten Abschnitt
  mit den vorhandenen Admin-/CSRF-geschuetzten Aktionen.
- Die Inventaranzeige umfasst bis zu 2000 Plesk-Regeln. Nicht darstellbare
  Datensaetze und eine unvollstaendige Liste werden explizit gemeldet.
- Plesk-Regeln ohne Namen erhalten einen sicheren Anzeigenamen; dies veraendert
  nicht die Erkennung von Guardian-eigenen Regeln.
- Die read-only Abfrage des Zielservers lieferte 25 Regeln, darunter 22 Regeln
  mit Portangaben (20 Plesk-Standarddienste und zwei benutzerdefinierte Regeln).
  Diese Beobachtung bestaetigt die Datenquelle, nicht die Installation oder
  Darstellung der neuen Version auf dem Server.

## In 0.28.50 ergaenzt

- Webschutz-Ereignisse und Guardian-Meldungen/Audit-Log werden als getrennte,
  per Tastatur bedienbare Tabs dargestellt. Die inaktive Tabelle bleibt
  verborgen; Filter und Auto-Refresh gelten fuer beide Ansichten.
- Beide Listen werden clientseitig mit 25 Eintraegen pro Seite paginiert.
  Filterwechsel setzt die Seite zurueck; Seitenzaehler und Grenzen werden
  angezeigt. Die Pagination bezieht sich auf die vom Server bereitgestellten
  Eintraege, derzeit maximal 200 WAF- und 200 Audit-Ereignisse.
- Der Audit-JSON-Export bleibt nur im Audit-Tab verfuegbar. Der Exportumfang
  folgt weiterhin dem serverseitigen Endpunkt.
- React-/TypeScript-Produktionsbuild und gezielte UI-/Navigationstests liefen
  lokal erfolgreich; ein neuer Live-Test oder eine Installation auf dem
  Plesk-Server wurde nicht ausgefuehrt.

## In 0.28.47 implementiert

### Fail2Ban-IP-Aktionen

- IPv4/IPv6 werden vor Befehlsaufrufen normalisiert und validiert.
- Eine exakte Laufzeitabfrage (`get JAIL banned IP`) muss bereits vor der
  Aenderung eine eindeutige Antwort liefern. Unbekannte Antwortformate verhindern
  die Aktion. Die auf 100 IPs begrenzte Dashboard-Anzeige dient nicht als Nachweis.
- Jail-bezogene Freigaben verwenden `plesk bin ip_ban --unban IP,JAIL`, wenn
  die Plesk-Binary vorhanden ist. Ohne Plesk wird der vorhandene Fail2Ban-Client
  genutzt. Ein fehlgeschlagener Plesk-Aufruf loest keinen zweiten Schreibversuch
  ueber einen anderen Adapter aus.
- Manuelles Sperren verwendet weiterhin `fail2ban-client set JAIL banip IP`.
  Die dokumentierte Plesk-CLI stellt keinen manuellen Sperrbefehl bereit.
- Nach einer Aenderung wird die exakte IP bis zu dreimal im Jail abgefragt.
  Fehler, unbekannte Antworten und widersprechende Zustaende ergeben keinen Erfolg.
- Anforderung, Fehler und verifizierter Abschluss erscheinen im bestehenden
  root-privaten Incident-Verlauf und dessen Export. Das ist kein neuer zentraler
  Audit-Dienst mit Akteurzuordnung oder manipulationssicherer Historie.

Ein Fehler nach dem Schreibversuch bedeutet, dass der Zustand manuell zu pruefen
ist. Das Update behauptet weder automatische Ruecknahme einer IP-Aktion noch
kernelwirksame Paketsperren allein aufgrund des Fail2Ban-Laufzeitstatus.

### Firewall-Bestaetigung

- Vor `--confirm` wird das Plesk-Regelinventar neu gelesen. Unvollstaendige oder
  unlesbare Listen verhindern die Bestaetigung.
- Bei hinzugefuegten Regeln muessen Name, exakte Quelle, Richtung, Klasse,
  Aktion und gegebenenfalls Port/Protokoll zur ausstehenden Aenderung passen.
  Doppelte Namen oder zusaetzliche Quellnetze verhindern die Bestaetigung.
- Bei geloeschten Regeln muss der Name auch aus dem Inventar verschwunden sein;
  eine vom Guardian-Parser nicht erkannte Restregel reicht nicht als Loeschnachweis.
- Nach dem Inventarabruf wird die Bestaetigungsfrist erneut geprueft. Eine zu
  spaete Antwort darf den Plesk-Rollback nicht nachtraeglich deaktivieren.
- Bei negativem Nachweis wird kein `--confirm` gesendet und die ausstehende
  Aenderung bleibt fuer Rollback oder explizite Ruecknahme erhalten.

Der Nachweis bezieht sich auf das Plesk-Regelinventar. Ein unabhaengiger
Verbindungstest in einer zweiten Sitzung ist weiter erforderlich. Die bestehenden
Plesk-Apply/Confirm-/Reset-Ablaeufe ersetzen kein vollstaendiges externes Backup.

## Lokal getestet

Umgebung: Windows, Python 3.14, vorhandene PHP-CLI und Node/npm.

- TypeScript-Typpruefung und Vite-Produktionsbuild.
- PHP-Syntax aller PHP-/PHTML-Dateien.
- Alle drei vorhandenen PHP-Smoke-Programme: Scan-Controller, Verwaltung und Updater.
- 14 neue portable Tests fuer reale Helper-Funktionen mit isolierten
  Systemgrenzen: IPv6, Plesk-Freigabe, direkter Fallback ohne Plesk,
  verzogerter Status, Fehler, unbekannte Antworten, Eingabevalidierung,
  Inventarabweichungen, unvollstaendige Listen und abgelaufene Fristen.
- Insgesamt 48 erfolgreiche portable Python-Tests einschliesslich vorhandener
  UI-Vertrags-, Versions- und ZIP-Pruefungen; keine Fehler oder uebersprungenen
  Tests in dieser gezielt ausgewaehlten Testsuite.
- Python-Syntaxpruefung der drei privilegierten Helfer und des Paketbuilders;
  `git diff --check` ohne Befund.

Die portablen Tests kompilieren die ausgewaehlten Funktionsdefinitionen aus dem
tatsaechlichen Helper, damit Windows keine Linux-Module importieren muss.
Sie ersetzen weder den vollstaendigen Helper-Import noch Linux-Systemtests.
Weitere Paket-/UI-Pruefergebnisse stehen im lokalen Testprotokoll unter
`dist/verification/`. Diese Protokolle sind nicht Bestandteil des Extensions-ZIP.

## Zusaetzlich auf dem bereitgestellten Plesk-Server getestet

Umgebung: Debian 13.7, Plesk 18.0.82, Python 3.13.5, Fail2Ban 1.1.1.
Die Tests liefen aus einer getrennten Quellcodekopie in einer transienten
systemd-Serviceumgebung: schreibgeschuetztes Serversystem, privates Netzwerk
mit ausschliesslich Loopback sowie separate `/tmp`, `/var` und `/run`.
Produktive Fail2Ban-/Datenbank-/systemd-Sockets waren in der Testumgebung
nicht erreichbar. Laufzeit, Speicher, Prozesse und CPU wurden begrenzt.

- Vollstaendige Python-Discovery: **203 Tests ausgefuehrt, 202 bestanden,
  ein Test uebersprungen, keine Fehler**. Der optionale native
  Snuffleupagus-Buildtest blieb deaktiviert.
- Die Suite umfasst echte isolierte HTTP-Tests fuer Bot-Schutz und ModSecurity,
  Linux-Dateiwache und Dateiberechtigungs-/Symlink-Pruefungen.
- Alle drei PHP-Smoke-Programme und saemtliche PHP-/PHTML-Syntaxpruefungen
  bestehen auch auf diesem Debian-System.
- Der neue Fail2Ban-Verifikator wurde zusaetzlich mit einer echten, ausschliesslich
  lesenden Abfrage am aktiven SSH-Jail erfolgreich geprueft.
- Die Livepruefung fand einen Parserfehler: Plesk liefert Standardregeln mit
  `name: null`. Diese Regeln werden nun anhand ihrer Klasse angezeigt; sie
  werden dadurch niemals zu Guardian-eigenen, bearbeitbaren Regeln.
- Nach Korrektur erkennt das Inventar alle **25 von 25** vorhandenen Regeln.
  Nicht erkannte Datensaetze markieren das Inventar als unvollstaendig und
  verhindern neue Firewall-Aenderungen sowie deren Bestaetigung.
- Ein veralteter Fail2Ban-Test wurde an die neue Laufzeitverifikation angepasst;
  ein weiterer Test verwendet jetzt einen temporaeren statt eines festen Datenpfads.
- Das echte Plesk-Firewallinventar hatte vor und nach den Tests denselben SHA-256.

Der reproduzierbare Runner liegt im Quellprojekt unter
`tools/run_isolated_server_tests.py`. Die vollstaendigen Protokolle liegen lokal
in `dist/verification/linux-tests-debian13-final.txt` und
`dist/verification/server-readonly-and-php.txt`.

## Weiterhin nicht verifiziert

- Installation/Upgrade im Plesk Extension Manager und Zustanderhalt im Livebetrieb.
- Ubuntu 24.04 und weitere Debian-/Plesk-/Fail2Ban-Versionen.
- Aktive Sperr-/Freigabeaktionen, IPv6-Paketsperren und konkrete Fail2Ban-Actions.
- Firewall-Apply, automatische Ruecknahme nach Verbindungsabbruch, Confirm und Reset
  auf dem Zielsystem sowie Wechselwirkungen mit vorhandenen Regeln.
- Produktive Plesk-WAF-/PHP-FPM-HTTP-Integration, externer Anbieterbetrieb,
  reale Mailzustellung und der native Snuffleupagus-Build.

Die installierte Erweiterung und produktiven Sicherheitskonfigurationen wurden
nicht geaendert. Es wurde kein Release veroeffentlicht. Aktive Live-Tests stehen
bis zur Klaerung der produktiven Nutzung des bereitgestellten Servers aus.

## Live-Integrationspruefung und Einschraenkung in 0.28.48

Die korrigierte Version wurde erneut in der abgeschotteten Linux-Umgebung
geprueft: **207 Tests, 206 bestanden, ein optionaler nativer Buildtest
uebersprungen**, keine Fehler. Alle drei PHP-Smokes und Syntaxpruefungen bestehen.
Das Protokoll liegt unter `dist/verification/live-048-tests.txt`.

Nach ausdruecklicher Betreiberfreigabe wurde 0.28.47 auf dem produktiven Server
installiert. Die Plesk-Einstellungen blieben unveraendert. Aktive IPv4- und
IPv6-Sperr-/Freigabetests am SSH-Jail mit reservierten Dokumentationsadressen
bestanden einschliesslich unabhaengigem Nachweis der Regeln im Paketfilter.
Beide Testsperren wurden wieder entfernt.

Der aktive Firewalltest bestand nicht: Plesk-CLI-Bestaetigungen schlugen fehl,
und native Hintergrundaktivierungen ueberschnitten sich. `--reset` nahm nur den
Datenbankentwurf zurueck. Im Fehlerpfad aktivierte Plesk zeitweise seine
Notfallkonfiguration. Die originalen Filtertabellen fuer IPv4/IPv6 einschliesslich
Fail2Ban-/Imunify-Ketten sowie die konsistente Firewall-Datenbank und das aktive
Plesk-Regelskript wurden anschliessend aus dem zuvor angelegten root-privaten
Backup wiederhergestellt. Das abschliessende Regelinventar entsprach bytegenau
dem Ausgangsbestand mit 25 Regeln.

Diese Firewall-Schreibstrecke gilt auf dem untersuchten Server als **nicht
freigegeben**. 0.28.48 wertet die root-private Datei
`/var/lib/guardian-lite/firewall-write-block.json` aus. Bei vorhandener Sperrdatei
werden saemtliche Guardian-Firewall-Aktionen vor dem ersten Plesk-Aufruf
abgewiesen. Die UI zeigt den Grund und sperrt die betroffenen Formulare.
Die echte Firewall bleibt eingeschaltet; reine Inventarabfragen und separate
Fail2Ban-Aktionen bleiben verfuegbar. Die Sperre bleibt bei Updates erhalten.
Sie darf erst nach nachgewiesen funktionierendem Apply/Confirm/Rollback entfernt
werden. Ein weiterer Test durch pauschales erneutes Apply ist keine Freigabe.

Zusaetzlich verhindert 0.28.48 eine neue Aenderung bei vorhandener nativer
Plesk-Aktivierungs-Pipe. Eine angeforderte Ruecknahme behaelt ihre ausstehende
Transaktion und wird als `rollback_requested` statt als abgeschlossen angezeigt.
Dies ist weiterhin kein unabhaengiger Nachweis einer aktiven Kernel-Ruecknahme.

## Nicht fertig implementierter Auftragsumfang

Die bestehenden Teilfunktionen bleiben erhalten. Offen bleiben insbesondere:

- sichere Filter-/Action-/Jail-Erstellung und getestete Plesk-spezifische
  Jail-Vorlagen;
- allgemeine Firewalladapter, vollstaendige Regelverwaltung und priorisierte
  systemweite Black-/Whitelist;
- kontinuierlicher Logstream und dauerhafte historische Angriffsaggregation;
- GeoIP-Laenderregeln, Ausnahmen und historische GeoIP-Auswertungen;
- allgemeine Sicherheitsprofile, wiederkehrende Angreiferregeln und Zeitplaene;
- Telegram, Discord, sichere Webhooks und konfigurierbare Benachrichtigungsregeln;
- einheitliche Konfigurationsversionierung, Export/Import und Wiederherstellung;
- vollstaendige Diagnosematrix und konsolidierte persistente Einstellungen.

## Installation und Update

1. Zuerst einen isolierten Plesk-Testserver und ein externes, wiederherstellbares
   Systembackup bereitstellen. Vorhandene Einstellungen, aktive Regeln und
   `/var/lib/guardian-lite/` sichern. Das Entwicklungs-ZIP nicht als bereits
   produktionsgeprueft behandeln.
2. Die SHA-256-Datei zusammen mit dem ZIP auf den Testserver uebertragen und dort
   mit `sha256sum -c guardian-lite-0.28.69.zip.sha256` pruefen.
3. Neuinstallation: `plesk bin extension -i /root/guardian-lite-0.28.69.zip`.
   Update: `plesk bin extension -g /root/guardian-lite-0.28.69.zip`.
4. Als direkt angemeldeter Plesk-Administrator oeffnen, Diagnose ausfuehren und
   vorhandene Routen, Einstellungen, Scans und Wiederherstellungsdaten pruefen.
5. Firewall-Apply/Confirm/Rollback ausschliesslich auf einem isolierten
   Testserver mit zweiter Verbindung und unabhaengigem Konsolenzugang pruefen.
   Auf dem untersuchten Produktivserver bleibt die Guardian-Firewall-Schreibsperre
   aktiv; dort keine Firewall-Schreibtests oder manuelle Entfernung der Sperrdatei
   durchfuehren. Ein fehlgeschlagener Test muss den unveraenderten Ausgangsbestand
   nachweislich wiederherstellen.
6. Erst nach erfolgreicher Zielsystempruefung ueber einen produktiven Einsatz
   entscheiden. Detaillierte Voraussetzungen stehen in [MANAGEMENT.md](MANAGEMENT.md)
   und [SECURITY.md](SECURITY.md).

## Technische Referenzen

- [Plesk ip_ban CLI](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/ip_ban-ip-address-banning-fail2ban.73594/)
- [Fail2Ban-Client: offizielle Manpage](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1)
