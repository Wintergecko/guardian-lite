## 0.28.69 – Malware-Scan-Ressourcenprofile und Queue-Kontrolle

- Fuehrt Standard- und Niedrige-Last-Profile mit dokumentierten CPU-, Laufzeit-, Dateigroessen-, Scanmengen-, Datei- und Rekursionsgrenzen ein; ein serverweites RAM-Limit ist nicht enthalten.
- Ermoeglicht das Pausieren und Fortsetzen der root-privaten FIFO-Warteschlange. Ein laufender Scan wird nicht beendet; neue und geplante Auftraege bleiben eingereiht.
- ClamAV-Grenzwerttreffer und unvollstaendige/laengere Scans werden als teilweise geprueft angezeigt. Grenzwerttreffer gelten nicht als Malware und lassen sich nicht quarantainisieren; ein Teilergebnis wird nie als sauber ausgegeben.
- Vermeidet ClamAV max-scantime, weil diese Option eine zeitlimitierte Datei als sauber ueberspringen kann; CPU- und Wandzeitabbrueche werden stattdessen als Teilscan ausgewiesen.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.69.

## 0.28.68 – Gezielte globale Scanauftraege

- Ermoeglicht manuelle Scanauftraege fuer mehrere ausgewaehlte Plesk-Domains oder alle gehosteten Domains.
- Die Auswahl ist auf 100 Domains begrenzt und wird nur vollstaendig in die FIFO-Warteschlange uebernommen, wenn ausreichend Platz vorhanden ist; bereits laufende oder wartende Domains werden nicht doppelt eingereiht.
- Ziel-Domains werden aus der Plesk-Hostingliste abgeleitet und erneut im privilegierten Helfer geprueft. Die Auswahl wird als begrenztes JSON ueber stdin uebergeben.
- Serielle Scan-Worker und die bestehende Queue-Grenze von 100 Auftraegen bleiben erhalten.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.68.

## 0.28.67 – Flexible Scanintervalle je Domain

- Fuehrt opt-in Scanintervalle von 24 Stunden, 7 Tagen und 30 Tagen pro gehosteter Domain ein; aktive Intervalle lassen sich speichern oder die Planung deaktivieren.
- Der stuendliche Plesk-Scheduler beachtet das gespeicherte Intervall. Bestehende aktivierte Planungen ohne Intervall bleiben kompatibel und verwenden weiterhin 24 Stunden.
- Begrenzte FIFO-Warteschlange und serielle Ausfuehrung bleiben erhalten; ein Scheduler-Lauf kann den Scanstart um bis zu eine Stunde verschieben.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.67.

## 0.28.66 – Zeitbegrenzte Plesk-Portregeln

- Ergaenzt 1h/24h/7d Laufzeiten fuer Guardian-Portfreigaben und Portsperren.
- Ablaufzeiten werden erst nach Plesks bestaetigtem Aenderungsablauf gespeichert; der Stundentask entfernt bis zu zehn faellige Guardian-IP- oder Portregeln je Lauf.
- Portregeln werden bei automatischer Entfernung nochmals anhand des Guardian-Regelnamens und der aktuellen numerischen Plesk-ID verifiziert; fremde Regeln bleiben unberuehrt.
- Behebt die Anzeige „Modus unbekannt“ bei der Plesk-Ausgabe `[waf-rule-engine]` mit Status in der Folgezeile; die Anzeige erkennt jetzt die echte Serverantwort `on`, `off` oder `DetectionOnly`.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.66.
- Auf `server.gz590.eu` wurden in diesem Schritt keine Firewallregeln geaendert; die Plesk-Kernelwirkung der neuen Portlaufzeiten bleibt live unverifiziert.

## 0.28.65 – Baseline-Herkunft und Anacron-Pruefung

- Zeigt bei Good-File-Baselines den sauberen Quellscan und die ausdrueckliche Administratorfreigabe; reparierte Funde nennen Baseline-ID und Good-File-SHA-256.
- Nimmt `/etc/anacrontab` in die read-only Cronjob-Pruefung auf, zusaetzlich zu Cron-Verzeichnissen und Benutzer-Spools gaengiger Linux-Layouts.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.65.

## 0.28.64 – Plesk-native Modulnavigation

- Richtet die Guardian-Navigation an Plesks horizontalen Tabs mit aktiver Unterstreichung und leichten Dropdown-Menues aus.
- Entfernt die doppelte Seitentitelzeile und passt die Ansichten fuer schmale Inhaltsbreiten an.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.64.

## 0.28.63 – Weitere Admin-Tools read-only erkennen

- Ergaenzt die bounded Pfad-/Quellmarkerpruefung um phpPgAdmin, SQL Buddy, SQLiteManager und phpLDAPadmin.
- Erkennt versionierte Anwendungsverzeichnisse; Tests decken positive Installationspfade und einen gleichnamigen Negativkandidaten ab.
- Die Funde bleiben manuelle Pruefhinweise. Die Erkennung veraendert, quarantiniert oder repariert keine Datei.
- Synchronisiert Erweiterungs-, UI-Paket-, Cache-, Dokumentations- und Release-Version auf 0.28.63.

## 0.28.62 – Plesk-natives Dashboard-Layout

- Passt Dashboard-Karten, Text, Statusfarben und Zeitraum-Schaltflaechen an Plesks Oberflaechenstil an.
- Stapelt Status- und Geodatenkarten nach der realen Inhaltsbreite, damit sie neben der Plesk-Seitenleiste nicht ineinanderlaufen.
- Synchronisiert Erweiterungs-, UI-Cache-, Dokumentations- und Release-Version auf 0.28.62.

## 0.28.61 – Baseline-Speicherquote je Domain

- Begrenzt gespeicherte Good-File-Baselines zusaetzlich auf 128 MiB je Domain; die globale Grenze bleibt 512 MiB.
- Zeigt Verbrauch, Domain-Quote und verfuegbaren Speicher im Plesk-Speicherbereich an.
- Entfernt unvollstaendige Baselines bei Ueberschreitung der globalen oder Domain-Quote.
- Lehnt neue Baselines ab, wenn vorhandener Baseline-Speicher nicht vollstaendig gemessen werden kann.
- Synchronisiert Erweiterungs-, UI-Cache-, Dokumentations- und Release-Version auf 0.28.61.

## 0.28.60 – CMS-spezifische Bot-Challenge-Profile

- Fuehrt feste WordPress-, Joomla- und allgemeine Login-Profile fuer Turnstile ein; API-Pfade und WordPress XML-RPC bleiben ausserhalb der neuen Profile.
- Behaelt vorhandene Installationen ohne Profil in einem Kompatibilitaetsprofil, statt deren Verhalten stillschweigend umzudeuten.
- Erkennt veraltete Heartbeats, baut inotify-Watches nach Queue-Ueberlauf neu auf und startet einen Vollscan. Ueberlaufzeiten bleiben ueber Worker-Neustarts erhalten; nach mehr als drei pro Stunde bleibt die Abdeckung eingeschraenkt, bis der Betreiber den Monitor neu aktiviert.
- Synchronisiert Erweiterungs-, UI-Cache-, Dokumentations- und Release-Version auf 0.28.60.

## 0.28.59 – Inotify-Wiederherstellung und Abdeckungsstatus

- Ergaenzt Heartbeat- und Abdeckungsstatus, Watch-Neuaufbau sowie automatische Vollscans nach inotify-Queue-Ueberlaeufen.
- Begrenzt automatische Wiederherstellung auf drei Ueberlaeufe pro Stunde und behaelt den eingeschraenkten Status bei weiteren Ereignissen sichtbar.

## 0.28.58 – Admin-Tool-Erkennung erweitern

- Erweitert die read-only Markerpruefung um phpMiniAdmin, phpLiteAdmin und phpMyAdmin. Kandidaten benoetigen passende Dateinamen/Pfadsegmente und Quelltextmarker; keine Datei wird veraendert.
- Ergaenzt Fixtures fuer die drei Werkzeuge und aktualisiert Reichweite und Grenzen in der Dokumentation.
- Synchronisiert Extension-Version, UI-Cachekennungen, Dokumentation, Tests und Release-Metadaten auf 0.28.58.

## 0.28.57 – Hashverkettetes Verwaltungs-Audit

- Protokolliert schreibende Manager-Aktionen mit Plesk-Login, Status, Backup-IDs und Vorher/Nachher-Fingerprints fuer Manager-, PHP-, WAF-/CRS- und Website-Konfigurationen.
- Fuehrt ein root-privates, append-only JSONL-Journal mit Hashkette und verifizierbarem JSON-Export ein. Bei Manipulation oder Erreichen von 10 MiB werden Manager-Schreibaktionen abgelehnt.
- Synchronisiert Extension-Version, UI-Cachekennungen, Dokumentation, Tests und Release-Metadaten auf 0.28.57.

## 0.28.56 – Joomla-Core-Teilpruefsummen

- Ergaenzt eine manuelle, read-only Pruefung versionierter Joomla-Core-PHP-, JavaScript- und INI-Dateien mit SHA-256.
- Hashlisten werden ueber HTTPS von Akeeba Panopticon geladen; die Joomla-Version wird dabei an den Drittanbieter uebermittelt.
- Berichte bleiben als Teilpruefung gekennzeichnet. Die Quelle ist nicht signiert; es gibt keine Reparatur, keine Magento-Pruefung und keine Aussage zu nicht indizierten Dateien.
- Passt Navigation, Panels, Formulare und Farbmodus an die Plesk-Oberflaeche an; verwendet Plesk-Theme-Tokens und entfernt die eigenstaendige dunkle App-Huelle.
- Synchronisiert Extension-Version, UI-Cachekennungen, Dokumentation und Release-Metadaten auf 0.28.56.

## 0.28.55 – Plesk-Regeln eindeutig zuordnen

- Die read-only Firewall-Tabelle zeigt jetzt die Plesk-Regel-ID jeder Zeile,
  damit gleich aussehende Eintraege im Plesk-Modul wiedergefunden werden.
- Der Duplikathinweis vergleicht saemtliche angezeigten Regelmerkmale
  einschliesslich Name; abweichend benannte Regeln werden nicht als Duplikate
  gezaehlt. Es werden weiterhin keine Regeln bearbeitet oder entfernt.

## 0.28.54 – Plesk-Firewall-Duplikat-Hinweis

- Die read-only Regelliste zaehlt Eintraege mit identischen sichtbaren Feldern
  fuer Aktion, Richtung, Regelklasse, Quelle und Port; unterschiedliche
  Plesk-Regel-IDs werden vorausgesetzt.
- Moegliche Duplikate werden nur als Pruefhinweis angezeigt. Sentinel bewertet
  sie nicht als Fehler und veraendert oder loescht keine Plesk-Regeln.
- Weitere, von Plesk eventuell gelieferte Felder werden nicht verglichen.
  Inventargrenzen werden ausgewiesen; die verbindliche Pruefung erfolgt im
  Plesk-Firewall-Modul.

## 0.28.53 – Globale Fail2Ban-Defaults

- Ergänzt eine Plesk-geschützte Oberfläche zum Lesen, Sichern, Ändern und
  Wiederherstellen von `MaxRetry`, `FindTime` und `BanTime` in `[DEFAULT]`.
- Bestehende jail-spezifische Abschnitte werden beim Ändern oder Wiederherstellen
  erhalten. Änderungen erfordern einen aktuellen Konfigurations-Fingerprint,
  ein Backup, `fail2ban-client -t`, einen vollständigen Fail2Ban-Reload und
  unabhängige Laufzeitprüfungen mit Rollback bei Fehlern.
- Die Oberfläche warnt vor dem vollständigen Dienst-Reload. Fail2Ban zeigt über
  seine CLI nicht, ob ein Jail einen Wert von `[DEFAULT]` erbt; diese Grenze
  wird ausdrücklich dargestellt.
- Keine Live-Änderung auf dem Plesk-Server und kein Firewall-Apply in diesem
  Release.

## 0.28.52 – Compose-Zugangsdaten-Warnung

- Warnt im Compose-Erstellungs- und YAML-Editor vor wahrscheinlichen Klartextwerten bei Variablennamen wie Passwort, Token, Secret oder API-Key.
- Die Warnung zeigt keine Konfigurationswerte und veraendert YAML nicht; sie ersetzt weder Geheimnisverwaltung noch Rotation oder Backup-Pruefung.
- Ergaenzt die Dokumentation zu Docker Secrets, root-privaten Umgebungsdateien und gespeicherten Compose-Backups.

## 0.28.51 – Docker-Verwaltung

- Fuegt einen Docker-Menuepunkt mit Echtzeit-Inventar, Start/Stop/Neustart, Logs und bearbeitbaren CPU-/RAM-/Neustart-Limits hinzu.
- Ermoeglicht das Erstellen begrenzter Standalone-Container und das Verwalten von Docker-Compose-Projekten einschliesslich YAML-Editor, Syntaxpruefung, Versionsbackups, Wiederherstellung und getrenntem Anwenden.
- Plesk-Admin-/CSRF-geschuetzte Endpunkte und ein fester Root-Helper verwenden ausschliesslich argumentbasierte Docker-Aufrufe; keine Docker-Exec-, Host-Verzeichnis-Mount- oder privilegierten Containeroptionen beim Standalone-Erstellen.
- Loeschaktionen entfernen keine Images oder Volumes. Sentinel-Projekte koennen nach bestaetigtem Compose-Down geloescht werden; deren YAML wird vorher gesichert.
- Docker-CLI, Daemon und Compose v2 bleiben externe Voraussetzungen. Kein Docker-Live-Test und keine Serverinstallation in diesem Release.

## 0.28.50 – Ereignis-Tabs und Pagination

- Trennt Webschutz-Ereignisse und Guardian-Meldungen/Audit-Log in eigene, zugängliche Tabs mit jeweils eigenem Inhalt.
- Ergänzt clientseitige Pagination mit 25 Einträgen pro Seite, Treffer-/Seitenanzeige und deaktivierten Grenzen.
- Filter setzen die Pagination zurück; Suche, Schweregrad, Zeitraum, Auto-Refresh und Audit-Export bleiben erhalten.
- React-/TypeScript-Build sowie gezielte UI-, Navigations- und Regressionstests bestanden.

## 0.28.49 – Plesk-Portregeln vollstaendig anzeigen

- Zeigt im Port-Tab alle von Plesk gelieferten Regeln mit Portangaben, darunter Standarddienste und benutzerdefinierte Plesk-Regeln.
- Haelt Plesk-Regeln read-only und getrennt von Guardian-eigenen Regeln, die weiterhin separat verwaltet werden.
- Erhoeht die vollstaendige Inventaranzeige auf 2000 Eintraege und meldet nicht darstellbare Plesk-Datensaetze transparent.
- Verifiziert read-only am Zielserver: 25 Regeln insgesamt, davon 22 mit Ports; 20 Standarddienste und zwei benutzerdefinierte Regeln.

## 0.28.48 – Firewall-Incident-Sperre und ehrlicher Ruecknahmestatus

- Ergaenzt eine root-private, updatefeste Firewall-Schreibsperre nach fehlgeschlagenen Live-Integrationspruefungen. Der Grund erscheint in der Oberflaeche; betroffene Formulare sind nicht bedienbar. Die laufende Firewall und Fail2Ban werden dadurch nicht deaktiviert.
- Verhindert neue Guardian-Firewall-Aenderungen, solange die native Plesk-Aktivierungs-Pipe vorhanden ist.
- Meldet `--reset` ausschliesslich als angeforderte Ruecknahme, behaelt die ausstehende Transaktion und verhindert deren nachtraegliche Bestaetigung.
- Der Live-Test auf Plesk 18.0.82/Debian 13 zeigte fehlgeschlagene CLI-Bestaetigungen und asynchrone Aktivierungsueberschneidungen. Originalregeln und Filterketten wurden aus dem vorher angelegten Backup wiederhergestellt; schreibende Sentinel-Firewallverwaltung bleibt dort gesperrt.

## 0.28.47 – Verifizierte Sicherheitsaktionen

- Uebergibt zu loeschende Firewall-Regel-IDs mit dem von der Plesk-CLI dokumentierten Parameter `-ids`.
- Korrigiert die Inventarisierung namenloser Plesk-Standardregeln: auf dem Testziel werden 25 statt bisher 2 Regeln erkannt. Unbekannte Datensaetze markieren das Inventar als unvollstaendig.
- 203 Linux-Tests auf Debian 13.7/Plesk 18.0.82 ausgefuehrt: 202 bestanden, optionaler nativer Buildtest uebersprungen. Zusaetzlich PHP-Smokes, isolierte HTTP-Tests und lesende Liveadapter-Pruefungen; keine aktiven Produktionsregelaenderungen.
- Prueft bei manuellen Fail2Ban-IP-Aktionen vorab die Verfuegbarkeit der exakten Statusabfrage und nach der Aenderung den Laufzeitstatus; unbekannte und abweichende Antworten bleiben Fehler.
- Verwendet fuer Jail-bezogene Freigaben bevorzugt die dokumentierte Plesk-CLI. Manuelle Sperren bleiben beim Fail2Ban-Client, da Plesk dafuer keinen Befehl dokumentiert.
- Protokolliert angeforderte, fehlgeschlagene und verifizierte IP-Aktionen im bestehenden Incident-Verlauf.
- Bestaetigt Firewall-Aenderungen erst nach unabhaengiger Pruefung des vollstaendigen Plesk-Regelinventars. Fehlende, abweichende oder doppelte Regeln verhindern die Bestaetigung; der Plesk-Rollback bleibt aktiv.
- Ergaenzt portable Tests der echten Verifikationsfunktionen und liefert Architektur sowie ehrlichen Implementierungs-/Teststatus im ZIP mit.
- Keine vollstaendige Umsetzung aller zwoelf Sentinel-Module; kein neuer Nachweis fuer Plesk-Livebetrieb oder Paketfilterwirkung. Details in SENTINEL-STATUS.md.

## 0.28.46 – Diagnoseergebnisse lesbarer dargestellt

- Nutzt im Diagnosebereich die volle Inhaltsbreite fuer Pruefungen statt einer schmalen rechten Spalte.
- Ordnet einzelne Systempruefungen in ein responsives Kartenraster und uebersetzt weitere Ergebnisfelder.

## 0.28.45 – Einstellungsformulare vereinheitlicht

- Vereinheitlicht Feldbreiten, Abstaende und Aktionsbereiche in Speicher-, Diagnose-, Dienstschluessel- und Update-Einstellungen.
- Formatiert auch Select-Felder konsistent und passt die Formulare responsiv fuer schmale Ansichten sowie den Dunkelmodus an.
- Bestehende Plesk-Aktionen, CSRF-Felder und Formularwerte bleiben unveraendert.

## 0.28.44 – Einstellungsfelder vereinheitlicht

- Richtet die AbuseIPDB- und Turnstile-Schluesselfelder in einem responsiven Formularraster mit gleicher Breite, Hoehe und Ausrichtung aus.
- Gruppiert Einwilligung, Schluessel-Loeschoption und Speichern-Aktion klar und verbessert Fokus-/Dark-Mode-Darstellung.
- Die POST-Felder und bestehende CSRF-geschuetzte Speicheraktion bleiben unveraendert.

## 0.28.43 – Verwaltungsbereich geordnet

- Fuegt fuer `guardian-tab-settings` eine klare React-Verwaltungsübersicht mit Gruppen fuer Speicher/Wiederherstellung, Dienst-Schluessel/Integrationen und Wartung/System hinzu.
- Verlinkt die vorhandenen Einstellungsbereiche, ohne deren Formulare, Aktionen oder Plesk-Controller zu veraendern.
- Die Verwaltungsübersicht wird beim direkten Aufruf des Verwaltungs-Tabs als Einstiegsseite angezeigt.

## 0.28.42 – Theme-Umschaltung vereinheitlicht

- Helles und dunkles Design werden auf React-Dashboard, Firewall- und Ereignisansichten konsistent angewendet.
- Die Auswahl bleibt bei Navigation und Seitenaktualisierung erhalten; der Schalter gibt seinen Zustand barrierefrei aus.
- Ergaenzt helle Lesbarkeit fuer React-Steuerelemente und dunkle Farben fuer wichtige Legacy-Plesk-Status- und Ausgabebloecke.

## 0.28.41 – Plesk-Firewall in React

- Migriert die Plesk-Regelübersicht in eine React-Ansicht mit Regelzählern sowie Suche und Aktionsfilter.
- Übergibt ausschließlich begrenzte, normalisierte Firewall-Bestandsdaten; nicht verfügbare Zustände werden explizit angezeigt.
- Die Ansicht bleibt read-only: Firewall-Änderungen laufen weiterhin über bestehende Plesk-Controller mit Admin-/CSRF-Prüfung und Rückfallbestätigung.
- Weitere Firewall-Menüpunkte und Modul-Inhalte werden schrittweise migriert.

## 0.28.40 – React-Ereignisansichten

- Migriert Webschutz-Ereignisse und Incidents in React: Suche, Schweregrad- und Zeitraumfilter, Auto-Aktualisierung und JSON-Export.
- Uebergibt begrenzte WAF- und Incident-Daten aus dem serverseitigen Plesk-Status sicher an React.
- React-Navigation wechselt ueber ein eigenes Ereignis, ohne Legacy-Menueeintraege programmatisch anzuklicken.
- Die Inhalte weiterer Module werden weiterhin schrittweise migriert; Plesk-Controller und bestehende Schutzgrenzen bleiben erhalten.

## 0.28.39 – WAF-IP und Audit-Zeit erkennen

- Liest ModSecurity-Zeitstempel mit Mikrosekunden sowie die Quell-IP aus dem protokollierten `X-Real-IP`-Header des Abschnitts B.
- Ergaenzt einen Regressionstest fuer das tatsaechliche Plesk-Audit-Logformat.

## 0.28.38 – Mehr Platz fuer die Ansicht

- Entfernt den dauerhaft eingeblendeten Beta-Hinweis aus dem Kopfbereich, sodass die Sentinel-Inhalte weiter oben beginnen.
- Zeigt die relevanten ClamAV-, Quarantaene- und Baseline-Hinweise kompakt direkt beim Malware-Scan.

## 0.28.37 – WAF-Ereignisse mit IP und Zeit

- Liest Quell-IP und Zeitstempel aus ModSecurity-Audit-Abschnitt A sowie Apache-Fehlerlogzeilen mit IPv4-Client und Port.
- Ergaenzt Parser-Regressionstests fuer beide Logformate.

## 0.28.36 – Sidebar im Vordergrund

- Hebt die Sentinel-Sidebar samt Untermenues vor den Inhaltsbereich, damit Navigation und seitliche Menue-Overlays nicht verdeckt werden.
- Aktualisiert Asset-Versionen, damit Browser die korrigierten Styles laden.

## 0.28.35 – Volle Plesk-Inhaltsbreite

- Sentinel nutzt die gesamte Breite des von Plesk bereitgestellten Inhaltsbereichs statt einer festen Maximalbreite.
- Entfernt den alten zusaetzlichen linken Einzug der Modulansicht, der neben der neuen Sidebar erneut Platz reservierte.
- Aktualisiert Asset-Versionen, damit Browser die korrigierten Styles laden.

## 0.28.34 – Klarere Sentinel-Navigation

- Sidebar-Untermenues oeffnen sich als seitliches Overlay, ohne die restlichen Menuepunkte nach unten zu verschieben.
- Beim Aufrufen eines Plesk-Moduls ersetzt dessen Ansicht das Sentinel-Dashboard, statt unterhalb davon angehaengt zu werden.
- Die Dashboard-Startansicht blendet den zusaetzlichen Plesk-Modulbereich aus; Sentinel bleibt ueber das Markenfeld erreichbar.

## 0.28.33 – Sentinel-Oberflaeche und Fail2Ban-Jail-Verwaltung

- Fuehrt die React-/TypeScript-Sicherheitszentrale mit deutsch/englischer Navigation, responsivem Layout, Hell-/Dunkelmodus und echten Serverstatusdaten ein; die Extension-ID und bestehenden Plesk-Module bleiben erhalten.
- Ergaenzt aktive Fail2Ban-Jail-Details und eine Admin-/CSRF-geschuetzte Konfiguration fuer MaxRetry, FindTime und BanTime.
- Schreibt Jail-Werte nur in eine Guardian-eigene Override-Datei, sichert den vorherigen Zustand, prueft Fail2Ban-Konfiguration und Laufzeitwerte und versucht bei Fehlern automatisch das Rollback.
- Ermoeglicht die Wiederherstellung eines ausgewählten Jails aus root-geschuetzten Backups, ohne Overrides anderer Jails zurueckzusetzen.
- Begrenzt WebShield-Pfadregeln auf die konfigurierten Pfade und aktualisiert CI/Release-Workflows fuer den reproduzierbaren UI-Build.
- Installierte Serverkonfigurationen wurden durch diesen Release nicht veraendert.

## 0.28.32 – Menü-Überarbeitung, Events und Dashboard

- Der Tab „Events“ zeigt Zeit, Regel, Schwere, Quell-IP und Blockiert-Status, mit Suche, Zeitraum-Auswahl (1 h, 24 h, 7 Tage, alle) und Auto-Refresh.
- „Alle Listen“: Fail2Ban-Sperren lassen sich gesammelt freigeben (bis 50 Einträge). Plesk-Regeln bleiben einzeln änderbar.
- Das Dashboard hat einen Zeitraum-Umschalter (24 h, 7 Tage, 30 Tage) und Empfehlungen aus vorhandenen Daten. Empfehlungen lassen sich ablehnen; „Anwenden“ springt nur zum Bereich.
- „Firewall-Debugausgabe“ steht im Firewall-Bereich. „Funktionsumfang“ ist aus dem Menü entfernt.
- Offen: Standard-Richtlinie für Ports und Pfad-Begrenzung für HTTP-Bot-Schutz pro Domain sind noch nicht umgesetzt.

## 0.28.31 – Firewall in Tabs, Ports und Events

- Die Firewall ist in Tabs aufgeteilt: Alle Listen, Plesk-Regeln, IP-Regeln, Ports sowie CrowdSec & Diagnose.
- Der Port-Bereich hat eine eigene Tabelle und ein eigenes Formular.
- Über der Liste „Alle Listen“ zeigt ein Zähler Weiß- und Schwarz-Einträge.
- Der Tab „WAF-Ereignisse“ heißt jetzt „Events“ und zeigt Anzahl, blockierte Ereignisse und die häufigsten Quell-IPs.
- Die Herstellersignatur-Bezeichnung in der Dokumentation ist neutral als „Herstellersignaturen“ formuliert.

## 0.28.30 – Firewall als Listen-Übersicht

- Der Tab „Firewall“ heißt jetzt „Alle Listen“ und zeigt die Sperren in Prioritätsreihenfolge: Weiß (Guardian-Allow-Regeln) schlägt Schwarz (Fail2Ban, CrowdSec, Deny-Regeln).
- Jede Zeile trägt ein Listen-Badge (Weiß/Schwarz) zusätzlich zur Quelle.
- Der Plesk-Bereich heißt „Ports & Plesk-Regeln“.
- Greylist und Anti-Bot-Challenge sind nicht enthalten, da Guardian dafür keine Datenquelle hat.

## 0.28.29 – Firewall-Übersicht neu geordnet

- Der Tab „Firewall“ zeigt eine gemeinsame Liste „Wirksame Sperren“ mit Quelle (Fail2Ban, Guardian·Plesk, CrowdSec), Ziel, Ablauf und passender Aktion.
- Drei Quellenkarten fassen den Status von Fail2Ban, Guardian·Plesk und CrowdSec zusammen.
- Der vollständige Plesk-Regelbestand liegt unter „Erweitert“ und ist standardmäßig eingeklappt. Die Such- und Filterfunktion bleibt erhalten.
- Die IP-Aktion warnt wieder davor, die eigene Administrator-IP zu sperren.

## 0.28.28 – Status pro Domain

- Der Tab „Webschutz & PHP“ zeigt pro Domain den aktuellen Plesk-WAF-Modus und den PHP-Anmeldeschutz (aktiv/aus) direkt neben den Schaltflächen.
- Neue schreibgeschützte Verwaltungsaktion `domain-status`; sie ändert nichts an Plesk oder an der Konfiguration.

## 0.28.27 – Bedienung von Aufträgen und Domain-Schutz

- Abgeschlossene, fehlerhafte und unterbrochene Aufträge lassen sich einzeln oder gesammelt aus dem Tab „Verwaltung“ löschen. Laufende Aufträge bleiben erhalten.
- Neuer Abschnitt „Domains · Schutzaktionen“ im Tab „Webschutz & PHP“: jede Domain hat ihre Schaltflächen für Plesk-WAF und PHP-Anmeldeschutz direkt daneben. Die bisherigen Auswahlfelder entfallen.
- Gespeicherte Dienst-Schlüssel werden als `************ (gespeichert)` angezeigt, statt leer zu wirken. Die Felder bleiben leer, damit beim Speichern kein Platzhalter als Schlüssel übernommen wird.

## 0.28.26 – Bereinigte Dokumentation

- Rein textliche Bereinigung: verbleibende Verweise auf Fremdprodukte aus README, Änderungsprotokoll, Management-, Sicherheits- und Funktionsdokumentation, CSS-Kommentaren, Oberflächentexten und Tests entfernt.
- Die Vergleichsdatei `FUNKTIONSUEBERSICHT.md` ersetzt den alten Dateinamen mit Herstellerbezug; Links in README und FEATURES wurden angepasst.
- Keine funktionalen Änderungen.

## 0.28.25 – Übersichtlicher Auftragsstatus

- Auftragsstatus im Tab „Verwaltung“ ist jetzt eine Tabelle mit Statusbadges (Wartet, Startet, Läuft, Abgeschlossen, Fehler, Unterbrochen), lesbaren Zeiten, Funden und Fehlertext.
- Laufende Aufträge zeigen einen Fortschrittsbalken; die Seite aktualisiert sich dabei automatisch.

## 0.28.24 – Fortschrittsanzeigen für Scans und lange Vorgänge

- Laufende oder wartende Malware-Scans zeigen einen Fortschrittsbalken mit Laufzeit; der Bericht aktualisiert sich alle 10 Sekunden, bis der Scan abgeschlossen ist.
- RapidScan-Zählwerte (geprüfte und übersprungene Dateien) werden vor dem ClamAV-Lauf gespeichert, damit sie während des Scans sichtbar sind.
- Lange Verwaltungsvorgänge (CRS-Bereitstellung, WAF-/Backup-/Prüfsummen-Audits, Reparaturmodus, Update-Installation) zeigen beim Absenden einen Balken. Abgebrochene Bestätigungsdialoge lösen keinen Balken aus.

## 0.28.23 – Cron-Audit: Fehlalarm bei mktemp behoben

- Die Heuristik `temporary-executable` meldet keine Zeilen mehr, in denen ein /tmp-Pfad nur als Ziel von `mktemp`, `mktemp -d`, `mkdir` oder `touch` vorkommt. Plesks eigenes `/etc/cron.weekly/fail2ban-vacuum` war ein Fehlalarm.
- Ausführung eines Skripts aus /tmp in Cron-Einträgen wird weiterhin gemeldet.
- WAF-Engine: Der vorherige Plesk-Modus wird jetzt auch im Abschnittsformat (`[waf-rule-engine]` mit Wert in der nächsten Zeile) erkannt. Vorher brach das Umschalten mit "konnte nicht eindeutig ermittelt werden" ab.
- Tests für beide Fälle ergänzt.

## 0.28.22 – Navigation und Chevron-Ausrichtung
- Behebt einen weißen Abstand über der Seitennavigation: das Menü sitzt jetzt bündig unter der grünen Kopfleiste.
- Richtet die Chevrons der aufklappbaren Navigationsgruppen rechts aus; Beschriftungen stehen linksbündig.
- Ändert nur die Darstellung per CSS; Markup, Formularziele und Aktionen bleiben unverändert.

## 0.28.21 – Dashboard-Layout im Komplettschutz-Stil
- Gestaltet die Administrationsoberfläche nach einer Dashboard-Vorlage: grüne Kopfleiste, helle Seitennavigation links mit aufklappbaren Gruppen und grünem Akzent für den aktiven Bereich.
- Passt Inhaltsfläche, Abstände und Buttonfarben an; auf schmalen Bildschirmen (unter 900 px) stehen Navigation und Inhalt untereinander.
- Ändert nur die Darstellung per CSS; Markup, Formularziele und Aktionen bleiben unverändert.

## 0.28.20 – Einheitliches Button-Design
- Vereinheitlicht Primär-, Neben- und Sicherheitsaktionen in allen Guardian-Tabs mit zurückhaltenden Farben und klaren Zuständen.
- Verbessert Größen, Fokus- und Hoverdarstellung sowie kompakte Aktionsbuttons.
- Hält Navigation und vorhandene Formularaktionen unverändert.

## 0.28.19 – Release-Metadaten
- Aktualisiert Modulversion, Cachekennungen, Dokumentation und Paketmetadaten.

## 0.28.18 – Firewall-Konsole und lesbare Regelpflege
- Ordnet Fail2Ban, Plesk-Firewall, CrowdSec, Guardian-Regeln und IP-Ausnahmen in klar getrennte Bereiche.
- Ergänzt kompakte Status- und Regelzähler sowie eine responsive Toolbar und lesbare Tabellen für die Firewall-Ansichten.
- Behält bestehende Firewall-Aktionen, Bestätigungsabläufe und Formularziele bei.

## 0.28.15 – PHP-Handler-Reload fuer dedizierte Pools

Guardian laedt nach PHP-Runtime-Aenderungen und Rollbacks nun neben dem gemeinsamen Plesk-FPM-Dienst auch alle laufenden dedizierten FPM-Pools derselben PHP-Version neu. Damit erreichen Simulation, Aktivierung und Wiederherstellung auch Websites mit eigenen PHP-FPM-Diensten.

Auf dem Testserver erfolgreich fuer PHP 8.4 geprueft: sechs dedizierte FPM-Dienste aktiv, Snuffleupagus geladen und Simulationsregel pro Domain gesetzt. shell_exec wurde im Simulationsmodus protokolliert und weiterhin ausgefuehrt. HTTP-Proben waren fuer zwei Sites moeglich; vier weitere beantworten Requests mit 403/404/502 oder werden von Anwendungs-Proxys bedient, daher ist deren Live-PHP-Aufruf nicht bestaetigt.

## 0.28.14 – Bestaetigte Aufbewahrungsbereinigung
- Ergaenzt eine Aufbewahrungsfrist mit Vorschau fuer alte PHP-/WAF-Backups und Good-File-Baselines.
- Entfernt Wiederherstellungspunkte erst nach separater Admin-Bestaetigung; die Vorschau wird vor der Bereinigung erneut gegen den aktuellen Bestand geprueft.
- Schuetzt aktive WAF-Rollbacks, ausgewaehlte und fuer Auto-Reparatur genutzte Baselines; behaelt mindestens drei neueste Sicherungen je Typ/Ziel und drei Baselines je Domain.
- Erweitert Tests und Betriebsdokumentation fuer Vorschau, Schutzregeln, Bestaetigung und veraltete Vorschauen.

## 0.28.13 – WAF-Formulare und globales Debugging
- Gruppiert WAF-Einstellungen in beschriftete Felder und klare Aktionsleisten; ersetzt leeres Roh-JSON durch einen lesbaren Regelstatus.
- Gestaltet CRS-Status, Bereitstellung, Aktivierung und Rollback als abgegrenzten Bereich mit responsiven Aktionen.
- Macht den bestehenden Diagnose-Schalter global fuer Helper-, Verwaltungs-, Hintergrund- und Updater-Aktionen; protokolliert nur feste Aktion, Ergebnis und Laufzeit.
- Zeigt denselben globalen Status samt Umschalter in Verwaltung und Firewall; Debug bleibt standardmaessig aus und die Logdatei begrenzt.

## 0.28.12 – OWASP CRS-Verwaltung
- Stellt offizielle OWASP CRS-v4-Minimal-Releases nach Downloadbegrenzung, Archivpfadpruefung und GPG-Signaturpruefung gegen einen fest gepinnten Fingerprint bereit.
- Verlangt separate Admin-Aktivierung; Apache-ModSecurity-/mod_unique_id-Erkennung, Konfigurationstest, Include-Pruefung, Reload und transaktionaler Rollback schuetzen vor fehlerhaften Includes.
- Zeigt bereitgestellte Versionen, aktive Konfiguration und Rollback im Verwaltungstab; aktive CRS-Konfiguration blockiert die Deinstallation bis zum Rollback.
- Fuegt Tests fuer manipulierte Archive/Assets, Fingerprintbindung und Konfigurationsfehler mit Wiederherstellung hinzu.

## 0.28.11 – Incident-Zeitreihe und Filter
- Erweitert die Incident-Ansicht auf bis zu 200 gespeicherte Ereignisse.
- Fuegt 24-Stunden-, 7-Tage- und 30-Tage-Filter, Kennzahlen, Ereignisverlauf sowie Suche und Schweregradfilter hinzu.
- Chart und Tabelle nutzen ausschliesslich bereits gespeicherte Incident-Metadaten; kein externer Dienst erforderlich.

## 0.28.10 – CrowdSec AppSec-Status
- Erkennt lesend CrowdSec-Dienst, AppSec-Erfassungsquelle, nur lokalen Listener, geladenes Apache-Modul, Einbindung der Bouncer-Konfiguration und aktivierte Weiterleitung.
- Zeigt Status in der Schutzverwaltung; Schluessel und Konfigurationsinhalte werden nicht ausgegeben.
- Installiert und aktiviert keine Fremdkomponenten; Hinweise zum manuellen Plesk-Test ergaenzt.
- Tests fuer lokale Listenerpruefung, Apache-Modulerkennung und Geheimnisausschluss hinzugefuegt.

## 0.28.9 – Optionale CrowdSec-Entscheidungen
- Zeigt aktive lokale CrowdSec-Entscheidungen begrenzt und validiert im Firewall-Bereich an.
- Einzelne IP-Entscheidungen vom Typ `ban` koennen manuell in Guardians bestaetigten Plesk-Firewallablauf uebernommen werden; Bereiche bleiben reine Anzeige.
- Installations-/Lizenzgrenzen dokumentiert; Guardian installiert weder CrowdSec noch einen Firewall-Bouncer und blockiert nicht automatisch.
- Tests fuer JSON-Auswertung, ungueltige Eintraege, Fehlerstatus und UI-Verknuepfung hinzugefuegt.

## 0.28.8 – Dropdowns im gesamten Modul
- Vereinheitlicht Kontrast, Schriftgroesse, Hoehe und Breite aller nativen Auswahlfelder in Hauptansicht und Verwaltung.
- Laesst Auswahlfelder in Aktionszeilen responsiv umbrechen und kuerzt lange Firewall-Aktionsnamen.
- Behebt abgeschnittene Eintraege in Fail2Ban-, Firewall-, Domain-, WAF-, Turnstile- und Reparaturauswahlfeldern.

## 0.28.7 – Kompakte Firewall-Auswahl
- Kuerzt die Fail2Ban-Aktionsnamen und setzt feste responsive Feldbreiten, damit Jail- und Aktionsauswahl nicht als abgeschnittene Punkte erscheinen.

## 0.28.6 – Sichtbare Fail2Ban-Auswahlfelder
- Verstaerkt die Kontrastregeln fuer Jail- und Aktionsauswahl mit ID-spezifischen CSS-Regeln und expliziten Feldstilen, damit Plesk-Formularregeln den ausgewaehlten Text nicht unsichtbar machen.

## 0.28.5 – Fail2Ban-Sperren und Dropdown-Lesbarkeit
- Zeigt aktuell von Fail2Ban gebannte IP-Adressen je Jail; begrenzt die sichtbare Liste und markiert fehlende oder gekuerzte Listen.
- Ermoeglicht die Freigabe einzelner IPs aus dem passenden Jail. Permanentes Sperren nutzt die Plesk-Firewall mit 60-Sekunden-Rueckfall und bestaetigungspflichtigem Verbindungstest.
- Macht die Text- und Hintergrundfarbe nativer Auswahlfelder explizit, damit Plesk-Themes die Auswahl nicht weiss auf weiss darstellen.

## 0.28.4 – Sanfte Navigationseffekte
- Modulansichten und Dropdowns erscheinen mit kurzen Einblendungen und dezenter Bewegung.
- Dropdown-Pfeile reagieren auf den Menuezustand; Menuepunkte erhalten eine kurze Hover-Bewegung.
- Betriebssystemeinstellung fuer reduzierte Bewegung deaktiviert alle neu hinzugefuegten Animationen.

## 0.28.3 – Einzelansichten und kompaktere Navigation
- Navigationspunkte zeigen jeweils nur das gewaehlte Modul; zusammengehoerige Funktionen bleiben unter Malware Scanner, Incidents, Firewall, Webschutz & PHP sowie Verwaltung gruppiert.
- Malware-Scanstart und letzter Bericht sind eigene Ansichten; umfangreiche Modulbereiche muessen nicht mehr als lange Gesamtliste durchsucht werden.
- Statische Menue-Fallbacks blenden geschlossene Untermenues ausdruecklich aus, auch wenn Plesk-Styles die Browser-Standarddarstellung ueberschreiben.
- Ausgewaehltes Modul bleibt waehrend der Sitzung erhalten; Asset-Cacheversion auf 0.28.3 aktualisiert.

## 0.28.2 – Obere Navigation
- Navigationsbereiche in eine horizontale Kopfzeile nach Dashboard-Vorlage verschoben; Unterpunkte erscheinen in Dropdowns.
- Guardian Lite Wortmarke, helle Kopfzeile, gruenes Aktivsignal und kompaktere Seitentitel eingefuehrt.
- Serverseitig gerenderte Menuepunkte bleiben ohne JavaScript als native Dropdowns und Sprunglinks nutzbar.

## 0.28.1 – Navigation auch ohne JavaScript
- Obere Menueleiste wird serverseitig gerendert und bleibt bei blockiertem oder nicht geladenem JavaScript sichtbar.
- JavaScript verbessert das statische Menue, schaltet Inhaltsbereiche um und verarbeitet auch Seiten, auf denen optionale Funktionsbereiche fehlen.
- Versionierte Assets und Release-Paket auf 0.28.1 aktualisiert.

## 0.28.0 – Menue-Neuordnung nach Dashboard-Vorlage

- Ersetzt die bisherigen Sammel-Tabs durch ein Seitenmenue fuer Dashboard, Malware Scanner, Incidents, Firewall, WebShield, PHP Runtime, Reputation Management und Einstellungen.
- Verschiebt funktionierende Scan-, Historien-, Ignorierlisten-, Reparatur-, Firewall-, Fail2Ban-, WAF-, Reputation-, Runtime- und Updatebereiche in passende Menues mit Unterpunkten.
- Kennzeichnet manuelle bzw. partielle Integrationen; nicht vorhandene Cloud-Schutzdienste wie KernelCare oder Cloud-Proactive-Defense erscheinen nicht als Guardian-Funktionen.
- Ohne JavaScript bleiben Inhalte sichtbar; alte Tab-Links werden auf passende Menues abgebildet.
- Tests fuer Menuezuordnung, Bereiche, PHP-Templates und Versionskonsistenz.

## 0.27.1 – Diagnose-Schalter in der Schutzverwaltung

- Der Firewall-Debugstatus kann zusaetzlich im Tab „Schutzverwaltung und Diagnose“ ein- und ausgeschaltet werden.
- Status und letzte Ereignisse werden dort aus derselben Einstellung wie im Firewall-Dashboard angezeigt.
- Tests fuer die zwei Admin-Schaltflaechen, CSRF-geschuetztes Controller-Routing und Management-Template.

## 0.27.0 – Plesk-Firewall-Dashboard und schaltbare Diagnose

- Plesks eingehende Erlauben-/Sperrregeln und Sperrregeln mit Zaehlern, Suche und Listenfilter anzeigen; Fremdregeln bleiben read-only.
- Guardian-eigene IP-/Portaktionen bleiben an Plesk gebunden und erfordern weiterhin den separaten Verbindungstest mit Ruecknahme.
- Firewall-Debugausgabe im Panel ein-/ausschaltbar, standardmaessig aus; root-private, auf 256 KiB begrenzte Ereignisse mit Zeit, Schritt, Exitcode und Laufzeit. Keine CLI-Argumente oder Firewall-Standardausgabe im Log.
- Greylist, Bot-Challenge, Reputation und globale Port-Policies werden als nicht durch Plesk bereitgestellt gekennzeichnet.
- Tests fuer Plesk-Regelinventar, Zaehler, sichere Debugrechte, Deaktivierung, Panel-CSRF und Such-/Filteroberflaeche.

## 0.26.0 – Mail-Warteschlange mit Wiederholungen

- Fehlgeschlagene Malware-E-Mail-Warnungen bleiben in einer root-eigenen, auf 100 Eintraege begrenzten Warteschlange erhalten.
- Plesks stuendlicher Task wiederholt Zustellungen mit wachsendem Abstand; nach sechs Fehlern wird ein Eintrag als ausgeschöpft markiert. Administratoren koennen manuell erneut versuchen.
- Panel zeigt offene und ausgeschöpfte Zustellungen sowie den letzten Transportfehler. Zustellung bleibt vom lokalen Mailtransport abhaengig und wird durch Exit-Code null nicht garantiert.
- Ereignisfehler werden im Incident-Protokoll festgehalten; Geheimnisse oder Dateiinhalte werden nicht in die Warteschlange geschrieben.
- Tests fuer Outbox-Berechtigungen/Validierung, Wiederholungen, Rueckstau, Controller-CSRF und Panelstatus.

## 0.25.0 – Guardian-IP-Ausnahmen

- Fuehrt eine kommentierte, serverweite IP-/CIDR-Ausnahmeliste fuer Guardian-eigene Firewall-IP- und Port-Sperren ein.
- Neue Guardian-Sperren, die ein Ausnahme-Netz schneiden, werden abgelehnt; ueberlappende Netze koennen nicht doppelt eingetragen werden.
- Die Ausnahmeliste aendert keine Plesk- oder Provider-Firewallregel und entfernt keine bestehenden Sperren. Vor dem Eintragen werden aktive Guardian-Sperren abgefragt.
- Aenderungen werden im Incident-Protokoll dokumentiert. Limit 200 Eintraege; IP-Netze unterliegen derselben /24-/64-Grenze wie Guardian-Sperren.
- Tests fuer Hinzufuegen, Entfernen, Kommentare, Ueberlappungen, Sperrkonflikte, CLI-Routing und Plesk-Controller.

## 0.21.0 – Joomla- und Magento-Datenbank-Streamscan

- ClamAV-Datenbankscan erkennt WordPress, Joomla oder Magento im Plesk-Document-Root.
- Joomla-configuration.php und Magento-app/etc/env.php werden als begrenzte statische Konfiguration gelesen; Guardian fuehrt PHP-Konfiguration nicht aus und lehnt dynamische Werte ab.
- Joomla/Magento-Exporte laufen ueber ein root-eigenes mysqldump/mariadb-dump als Website-Benutzer. Zugangsdaten stehen nur in einer kurzlebigen 0600-Clientdatei in einem privaten Temp-Verzeichnis und nie in Argumenten oder Berichten.
- SQL fliesst ohne Dumpdatei direkt in ClamAV. 512-MiB-/5-Minuten-Grenzen, Teilstatus bei Fehlern, begrenzte Signaturausgabe und keine Datenbankaenderungen bleiben erhalten.
- Lokale ClamAV-Signaturen ersetzen weder proprietaere Datenbank-Erkennung noch Datenbankbereinigung/CSV-Restore. Dynamische Konfigurationen und andere Datenbanktreiber bleiben nicht unterstuetzt.
- Regressionstests fuer statische Joomla-/Magento-Konfigurationen, dynamische PHP-Ausdruecke und private Credential-Weitergabe.

## 0.20.0 – WordPress-Datenbankscan mit ClamAV

- Optionale separate Aktion exportiert die WordPress-Datenbank ueber WP-CLI und leitet den Inhalt ohne temporaere Dumpdatei durch lokale ClamAV-Signaturen.
- Website-UID fuer Export und Scanner; feste Prozessargumente, begrenzte Laufzeit/CPU, maximale 512-MiB-Pipe, Prozessgruppen-Abbruch und begrenzte, bereinigte Trefferberichte.
- Export-/Scannerfehler und Limits koennen keinen sauberen Befund erzeugen. Keine automatische Bereinigung oder Aenderung; MDS-Signaturen werden nicht nachgebildet.
- Regressionstests sollen Clean-, Treffer-, Exportfehler- und Ueberlaufpfade mit echten isolierten Hilfsprozessen pruefen.

## 0.19.0 – WordPress.org-Themeintegritaet

- Neue manuelle Read-only-Pruefung vergleicht installierte Theme-Dateien mit dem HTTPS-Archiv derselben Version aus dem WordPress.org-Verzeichnis.
- Gepruefte Themes werden einzeln ausgewiesen; unbekannte Versionen, eigene/kommerzielle Themes und unsichere/unvollstaendige Archive erscheinen als unvollstaendig.
- Abweichungen erzeugen einen Incident, aber keine Datei wird veraendert. ZIP-/Dateigroessen, Anzahl, Pfade und HTTPS-Redirect-Ziele sind begrenzt/geprueft.
- Regressionstests fuer exakten Treffer, geaenderte Datei, Pfad-Traversal und nicht verfuegbare Theme-Version.

## 0.18.0 – Lokaler signaturgebundener RapidScan

- Lokaler Cache ueberspringt unveraenderte saubere Dateien nur bei gleichem ClamAV-Binary und unveraenderten lokalen Signaturdateien.
- Geaenderte/neue Dateien werden ueber eine sichere ClamAV-Dateiliste geprueft; Malwarefunde werden nie als sauber gecacht.
- Bei unvollstaendigem Inventar, Scannerwarnungen oder unsicherem Stand faellt Guardian auf Vollscan zurueck. Cache ist auf 16 Domains und 4 MiB je Domain begrenzt und in der Speicheranzeige enthalten.

## 0.17.0 – WordPress-Datenbankindikatoren

- Neue manuelle, read-only WordPress-Datenbankpruefung mit festen SELECT-Abfragen und begrenzter Laufzeit/Ausgabe.
- Berichte enthalten nur Tabellen-/Spaltennamen, numerische Zeilen-IDs und Regelkennungen; Treffer erzeugen Incidents.
- Heuristikstatus und Grenzen erklaeren, dass dies weder MDS noch vollstaendige Malware-Erkennung oder Bereinigung ist.

## 0.16.0 – Erkennung von Admin-Tools

- Domain-Scans erkennen in begrenztem Umfang Adminer- und TinyFileManager-Dateien anhand von Name und Quelltextmerkmalen.
- Kandidaten erscheinen separat als Admin-Tools zur manuellen Pruefung, nicht als Malware-Treffer; Guardian aendert oder loescht sie nicht.
- Symlinks und andere Dateisysteme werden nicht verfolgt. Scanzeit, Dateianzahl, Dateigroesse und Anzahl der Meldungen sind begrenzt; unvollstaendige Pruefungen werden gekennzeichnet.
- Tests fuer Treffer, harmlose Dateinamen, Symlink-Ausschluss und Grenzen.

## 0.15.0 – Speicheranzeige und manuelle Aufbewahrung

- Verwaltung zeigt Guardian-Speicher pro Bereich und freien Speicher des Datentraegers an.
- Baselines sind auf 512 MiB gesamt, 64 MiB und 5000 Dateien je Snapshot sowie 20 Verzeichnisse begrenzt; unvollstaendige Snapshots werden bei Fehlern entfernt.
- PHP-/WAF-Backups sind auf 256 MiB und 200 Eintraege begrenzt. Vollstaendige Bestandsbackups werden im Panel aufgelistet.
- Administratoren koennen unbenutzte Baselines und Backups nach Bestaetigung dauerhaft entfernen. Auto-Reparatur-Baselines und das aktive WAF-Rollback-Backup sind geschuetzt.
- Regressionstests pruefen Speicherverbrauch, Quota-Blockade und Loeschschutz.

## 0.14.0 – Malware-Scan-Warteschlange und Laststeuerung

- Manuelle und geplante Domain-Scans werden in einer root-privaten FIFO-Warteschlange mit maximal 100 wartenden Auftraegen serialisiert.
- Der stundenweise Plesk-Task reiht alle faelligen Domains ein; je Domain bleiben mindestens 24 Stunden zwischen tatsaechlichen Scanstarts. Ein Worker startet automatisch den naechsten Auftrag.
- Die Oberflaeche zeigt wartende Domains und Ausloeser an. Vollscans laufen weiterhin einzeln und mit niedriger CPU-Prioritaet; kein paralleler Scan-Sturm.
- Fehlerfaelle fuer FIFO-Dispatch, volle Warteschlange, Deduplizierung und Warteschlangenstatus abgesichert.

## 0.13.0 – Zeitbegrenzte Plesk-Firewall-Sperren

- Guardian-Firewall-Regeln koennen dauerhaft oder fuer 1 Stunde, 24 Stunden beziehungsweise 7 Tage gesetzt werden.
- Ablaufzeiten werden erst nach erfolgreicher Plesk-Bestaetigung gespeichert; der stündliche Plesk-Scheduler nimmt nur Guardian-eigene Regeln zurueck.
- Automatische Entsperrung nutzt Plesks Apply/Confirm-Rollback und protokolliert Fehler; maximal zehn abgelaufene Regeln werden pro Lauf bearbeitet.
- Dashboard zeigt Ablaufzeiten; der stuendliche Scheduler verarbeitet bis zu zehn Ablaufe pro Lauf und protokolliert groessere Rueckstaende.
- Regressionstests fuer TTL-Validierung, Ablaufmetadaten, sichere Entsperrung und Panel-Weitergabe.

## 0.12.0 – Plesk-Firewall-IP-Sperrliste

- Manuelle IP-/CIDR-Deny-Regeln ausschliesslich ueber die installierte Plesk-Firewall-CLI.
- Admin-Verbindungs-IP wird vor Sperren abgeglichen; IPv4-Netze breiter als /24, IPv6 breiter als /64 sowie lokale/reservierte Netze werden abgelehnt.
- Jede Aenderung nutzt Plesks 60-Sekunden-Rollback und bleibt unbestaetigt, bis ein separater Verbindungstest bestaetigt wurde.
- Fremde Plesk-Regeln werden nicht bearbeitet; Firewall-Aktivierung und automatische Reputation bleiben aus.
- Tests fuer Regelisolation, Lockout-Schutz, CIDR-Grenzen, Rollback/Bestaetigung und CSRF-geschuetzten Panel-Aufruf.

## 0.11.0 – WordPress.org-Pluginpruefsummen

- Manuelle WP-CLI-Pruefung fuer installierte Plugins mit verfuegbaren WordPress.org-Pruefsummen.
- Kommerzielle/eigene Plugins ohne oeffentliche Pruefsummen werden als nicht geprueft aufgelistet; der Status bleibt teilweise statt sauber.
- Treffer laufen als Website-UID, werden getrennt vom Core-Bericht gespeichert und veraendern keine Dateien.
- Regressionstests fuer Plugin-Abweichungen, ausgelassene kommerzielle Plugins, sicheren Aufruf und Statuskennzeichnung.

## 0.10.0 – WordPress-Core-Pruefsummen

- Neue manuelle Pruefung vergleicht WordPress-Core-Dateien ueber WP-CLI mit WordPress.org-Pruefsummen.
- WP-CLI laeuft mit festen Argumenten und Umgebungsvariablen als Website-UID, ohne Plugins/Themes/Packages und ohne unsicheren TLS-Fallback.
- Treffer werden begrenzt im Panel/Incident-Log gezeigt. Kein automatisches Reparieren; Plugins, Themes und eigene Dateien bleiben ausserhalb dieser Core-Pruefung.
- Regressionstests fuer saubere und abweichende Core-Dateien, sichere Ausgabe und unveraenderte Website-Dateien.

## 0.9.1 – Plattformunabhaengige Release-Pakete

- Der ZIP-Build normalisiert jetzt auch eingebettete Markdown-Dateien in Unterordnern auf LF, damit Windows- und Linux-Builds dieselben Paketdateiinhalte enthalten.
- Regressionstest fuer die Zeilenenden im Security-Dokument.

## 0.9.0 – Cronjob-Sicherheitspruefung

- Neue read-only Admin-Pruefung ueblicher System- und Benutzer-Cronpfade auf ausgewaehlte verdächtige Befehlsmuster.
- Ergebnis zeigt nur Quelle, Zeile, Regel und Schweregrad; Cronjob-Inhalte werden nicht exportiert und nichts wird automatisch geaendert oder geloescht.
- Gepruefte Grenzen (Anzahl/Groesse), ausgelassene Quellen und heuristischer Charakter werden im Ergebnis ausgewiesen; Funde gehen in den Incident-Verlauf.
- Regressionstest fuer Erkennung, Symlink-Ausschluss und Unveraendertheit der Cron-Dateien.

## 0.8.0 – Malware-Ignore-Liste und Funktionsabgleich

- Plesk-Admin kann exakte Datei-SHA-256-Funde je Domain administrativ ignorieren und wieder freigeben. Treffer bleiben sichtbar/gescannt; Warnung und automatische Baseline-Reparatur werden fuer diesen Inhalt unterdrueckt.
- Ignore-Liste hat Domain-/Gesamtlimits, Audit-Vorfaelle und Schutz fuer manuelle/automatische Reparatur gegen veraltete Berichte.
- Vollscan, Live-Wache, Scanbericht und Historie zeigen die Ausnahmen getrennt an.
- Funktionsabgleich mit Produktgrenzen und priorisiertem Plesk-Implementierungsplan ergaenzt.

## 0.7.1 – Abhaengigkeiten und Firewall-Status

- Plesk-Firewall-Erkennung prueft die aktuellen sowie bisherigen systemd-Service-Namen und unterscheidet installierte Erweiterung von aktivierten Regeln.
- Funktionsbezogene Betriebssystem- und Plesk-Komponenten dokumentiert; unnoetige globale Paketinstallation vermeiden.

## 0.7.0 – Opt-in-Schutzverwaltung und Diagnose

- Neuer Tab Verwaltung & Diagnose mit CSRF-geschuetzten festen Aktionen; Plesk >=18.0.55 wegen sicherer stdin-Uebergabe erforderlich.
- Snuffleupagus 0.14.0 aus festem Upstream-Commit als eigener Build-Benutzer installieren; Simulation/Aktivierung mit PHP-Probe, FPM-Konfigurationspruefung, Backup und Rollback.
- Guardian-ModSecurity-Regeln mit Vorschau, IP-Limit, Erkennungs-/Sperrmodus, Include-/Syntaxpruefung, Apache-Reload und Rollback; Domain-WAF-Modus via Plesk CLI.
- AbuseIPDB: ausdrueckliche Zustimmung, oeffentliche IPs, feste HTTPS-API, Schema-Pruefung und Stunden-Cache.
- Turnstile fuer PHP-Anmeldepfade via .user.ini: serverseitige Tokenvalidierung, signierte Clearance-Cookies, Ruecknahme mit Aenderungspruefung.
- Admin-freigegebene Good-File-Baselines; opt-in automatische Reparatur passender Vollscan-Funde, Originale in Quarantaene und kontrollierter Rollback. Kein Hersteller-Abgleich.
- Diagnose-JSON und optional kurzlebige HTTPS-PHP-Probe fuer Plesk-Praxistests.
- Neue isolierte Management-, PHP-HTTP- und echte Apache/ModSecurity-HTTP-Tests. Echte Plesk-Integrationstests fuehrt der Betreiber separat durch.

## 0.6.4 – Zuverlaessige Scanplanung und Verzeichniswechsel

- Geplante Scans ermitteln den letzten Lauf aus allen aufbewahrten Berichten; die Anzeigegrenze von 30 Berichten beeinflusst den 24-Stunden-Abstand nicht mehr.
- Live-Dateiwache entfernt Watches verschobener/geloeschter Teilbaeume und erfasst hineingeschobene Verzeichnisse unter ihrem neuen Pfad. Bei verschobenem/geloeschtem Document-Root wird der Monitor beendet.
- Regressionstests fuer viele neuere manuelle Scans sowie heraus- und hineinverschobene verschachtelte Verzeichnisse.
- Funktionsliste und Dokumentation auf den aktuellen Implementierungsstand gebracht.
- Plesk-End-to-End-Pruefung erfolgt separat auf dem Testserver; keine automatische Aktivierung zusaetzlicher Schutzregeln.

## 0.6.3 – Plesk-Document-Root-Resolver und automatische Release-Veröffentlichung

- Scanner, geplante Scans, Dateiwache und Quarantaene verwenden den zu jeder Domain in der Plesk-Hosting-Datenbank gespeicherten Document-Root statt `/var/www/vhosts/<domain>/httpdocs`.
- Zusatzdomains in gemeinsamen Abonnements und individuell konfigurierte Document-Roots werden unterstuetzt.
- Sicherheitspruefung: Kanonischer Pfad muss unter dem zugeordneten Plesk-Webspace liegen, ausserhalb liegende Symlinks sowie root-eigene Ziele werden abgelehnt.
- Plesk-Domainliste zeigt nur Domains mit Website-Hosting; der letzte manuelle Scan-Zielname bleibt bei der Rueckmeldung erhalten.
- Neue Tests fuer Zusatzdomains, Webspace-Isolation und Plesk-Datenbankantworten.
- Diese Version wird per freigegebenem GitHub-Release-Workflow nach bestandenen Tests veroeffentlicht.

## 0.6.2 – Domainauswahl und Scanplanung in Plesk

- Alle Formularaktionen benutzen die offizielle Plesk-URL via pm_Context::getActionUrl.
- Erzwungene kontrastreiche Auswahlfeld-Farben, unabhaengig von Plesk-Skins; ausgewaehlte Domain wird zusaetzlich als Text angezeigt.
- Opt-in-Planungsaktionen zeigen Erfolg oder Fehler direkt im Malware-Tab, auch nach einem Redirect.
- Der Malware-Tab bleibt nach Scan-/Planungsaktionen geoeffnet.
- Scanplanung validiert die Antwort des privilegierten Helfers, bevor Erfolg angezeigt wird.
- Tests fuer Plesk-Formular-URLs, Domainanzeige, Statusfeedback und Version.
- Keine automatisch aktivierten Scans, WAF- oder PHP-Schutzregeln. Kein echter VPS-End-to-End-Test.

## 0.6.1 – Update-Pruefung zeigt zuverlaessig Rueckmeldung

- Update-Formular nutzt offizielle Plesk-Action-URLs.
- Nach dem POST bleibt der Updates-Tab ueber URL-Fragment aktiv.
- Letzter Pruefstatus und GitHub-Fehler werden in Plesk sichtbar gespeichert.
- Pruefresultat ist maximal 30 Minuten lang zur Installationsbestaetigung gueltig.
- Der Button zeigt unmittelbar nach dem Absenden eine Statusmeldung.
- Keine stillen automatischen Updates; Installation weiterhin nur mit Admin-Bestaetigung.

## 0.6.0 – Opt-in-Echtzeit-Dateiwache und Incident-Zentrale

- Linux-inotify Echtzeitueberwachung pro freigegebener Plesk-Domain (max. 5 Domains / 450 Verzeichnisse je Domain), standardmaessig AUS.
- Neue/geaenderte PHP-Dateien: optionale ClamAV-Einzeldateipruefung als Website-UID, ohne automatische Dateiveraenderungen.
- Root-private Incident-Protokollierung mit begrenzter Groesse und JSON-Export aus Plesk (nur Administrator).
- Opt-in E-Mail-Warnungen fuer ClamAV-Malwareereignisse ueber lokalen Mail-Transport; Versand gedrosselt und Testfunktion.
- Neue Plesk-Registerkarte „Incidents“ mit Echtzeitmonitor, Protokoll und E-Mail-Konfiguration.
- Dry-run-nahe PHP-Handler-Konfigurationssicherung plus SHA-geschuetzter manueller Rollback-CLI-Helfer; keine Aktivierung auf Live-Websites.
- Beispiel eines stufenweisen ModSecurity-Botlimits (zunaechst nur Monitoring, keine automatische Sperre).
- GitHub CI mit Python 3.11 bis 3.13 und Ubuntu 22.04/24.04; echte Plesk-Multidistributions-Integrationstests stehen aus.
- Keine vollautomatische Malware-Reparatur, Snuffleupagus-Aktivierung, Bot-Challenges oder Cloud-Reputation ohne produktiv getestete Voraussetzungen.

## 0.5.2 – Updater-Button immer sichtbar

- Das Guardian-Repository Wintergecko/guardian-lite wird automatisch als Default verwendet, wenn noch keine Repository-Einstellung gespeichert ist.
- Die Schaltflaeche zum Pruefen auf neue Versionen ist im Updates-Tab immer sichtbar und kann ohne vorheriges Speichern benutzt werden.
- Manuell gespeicherte vertrauenswuerdige Repositories bleiben erhalten.
- Versionsnummern und Tests aktualisiert. Keine automatische Installation oder Aenderung aktiver Schutzregeln.

## 0.5.1 – GitHub-Updater Release-Pipeline repariert

- GitHub Actions testet die root-gebundenen Helper-Funktionen mit Root-Rechten auf isolierten Runnern.
- Python-3.11-kompatibles Path-Mocking im PHP-Runtime-Test.
- Release-Workflow baut erst nach bestandenen Tests eine installierbare ZIP-Datei mit SHA-256.
- Keine automatischen Änderungen am Schutzstatus, WAF, PHP oder Firewall.

## 0.5.0 – Uebersichtliche Plesk-Tabs und Feature-Liste

- Fuenf Bereiche: Uebersicht, Malware & Dateien, Angriffe & Schutz, Updates, Feature-Liste.
- Tastaturbedienbare Tabs mit ARIA-Rollen, Hash-Links und Wiederherstellung des letzten Tabs.
- Alle vorhandenen Formulare und POST-Aktionen bleiben bestehen.
- Ohne JavaScript bleiben alle Abschnitte sichtbar.
- Feature-Liste unterscheidet implementierte, manuell vorbereitete und offene Funktionen.
- Die Laufzeit-/Bot-Policies werden weiterhin nicht automatisch aktiviert.

## 0.4.1

- Updater-Repository-Feld akzeptiert nun owner/repo oder vollständige GitHub-URL.
- Prüfung, ob die Repository-Einstellung gespeichert wurde.
- Hinweis: Private GitHub-Releases sind noch nicht mit dem Updater nutzbar.

# 0.4.0 – PHP-Runtime-/HTTP-Bot-Integration (Opt-in)

- Konservative Anzeige von Plesk-PHP-Konfigurationen und WAF-Log-Bereitschaft.
- Snuffleupagus- und ModSecurity-Regelvorlagen mit Test-/Rollback-Hinweisen; standardmaessig deaktiviert.
- Keine automatischen produktiven Firewall-, NGINX-, PHP- oder WAF-Aenderungen.

# Changelog

## 0.3.0 – 2026-11-04

- Opt-in-Scanplanung ueber Plesk-Scheduler; stündliche Faelligkeitspruefung und Schutz vor parallelen Scans.
- Root-private Scan-Historie mit Einzelberichten und Rotation aelterer sauberer Berichte.
- Admin-bestaetigte Quarantaene und Wiederherstellung mit Fingerprint-, Pfad- und Nicht-Ueberschreiben-Pruefungen.
- Lesende WAF-Ereignisuebersicht aus dem Plesk-ModSecurity-Audit-Log.
- Manuelle Fail2Ban-IP-Sperre und Entsperre mit Validierung.
- Periodische Metadaten-Dateiaenderungspruefung fuer Websites mit aktivierter Planung.
- Erweiterte Tests, Datenschutz- und Sicherheitsdokumentation.
- GitHub-Release-Updater mit manueller Installation, ZIP-Verifikation und Release-Build-Workflow.

## 0.1.0

- Erstes Admin-Dashboard fuer Fail2Ban/ModSecurity/Firewall, manueller ClamAV-On-Demand-Scan.
## 0.22.0 – ClamAV-Pruefung fuer Cron-Dateien

- Read-only Cronjob-Audit ergaenzt die bestehenden Heuristiken optional um lokale ClamAV-Signaturen.
- Nur sicher gelesene, regulaere Cron-Dateien werden in ein privates temporaeres Verzeichnis kopiert; 4-MiB-/45-Sekunden-Grenzen, keine Bereinigung und kein Aendern der Cronjobs.
- Treffer werden mit urspruenglichem Pfad und bereinigtem Signaturnamen protokolliert; fehlendes ClamAV oder Fehler werden separat ausgewiesen.
- Cron-Erkennung kann andere proprietaere Regeln verwenden; ClamAV-Treffer sind keine vollstaendige Cron-Malware-Bewertung.
- Tests pruefen Trefferzuordnung und unveraenderte Quell-Dateien.

## 0.23.0 – Plesk-Portregeln fuer ausgewaehlte Quell-IPs

- Guardian kann einzelne TCP-/UDP-Ports fuer genau eine Quell-IP erlauben oder fuer ein begrenztes Quellnetz sperren.
- Jede Aenderung nutzt Plesks eigene CLI, 60-Sekunden-Rollback und explizite Bestaetigung nach getrenntem Verbindungstest.
- Die UI zeigt nur Guardian-eigene Regeln; Portfreigaben lassen sich ausschliesslich per gelisteter numerischer Regel-ID entfernen. Fremde Plesk-Regeln werden nicht veraendert.
- Globale Port-Policies, globale IP-Allowlisten, Greylisting, Provider-Firewalls und zeitbegrenzte Portregeln bleiben offen. Eine Allow-Regel kann globale Plesk- oder Provider-Sperren nicht ueberstimmen.
- Tests decken CLI-Argumente, Port-/Quellvalidierung, Admin-IP-Schutz, Listenfilterung, Loeschen eigener Regeln und Controller-Routing ab.

## 0.24.0 – Globale Malware-Ignore-Hashes

- Ergaenzt eine domainuebergreifende SHA-256-Ausnahmeliste neben den bestehenden domainbezogenen Ausnahmen.
- Ausgenommene Inhalte werden weiterhin gescannt und sichtbar berichtet; Malwarewarnungen und automatische Reparaturen werden fuer exakt diesen Inhalt unterdrueckt.
- UI zeigt den Geltungsbereich, erlaubt gezieltes Hinzufuegen/Entfernen und warnt vor domainuebergreifender Wirkung; Grenze 2.000 globale Eintraege.
- Tests pruefen Wirkung auf unterschiedliche Domains, sichtbare Treffer, Reparatursperre, Ruecknahme und Controller-Routing.

## 0.28.16 – Dashboard und Sperr-IP-Länderkarte

- Ergaenzt eine Dashboard-Kopfkarte mit Statusring, lokalen Schutzkomponenten und kompakten Kennzahlen.
- Zeigt aktuelle sichtbare Fail2Ban-/CrowdSec-Sperren und blockierte WAF-IP-Adressen in einer interaktiven Laenderkarte sowie als Rangliste.
- Geolokalisierung laeuft ausschliesslich lokal mit DB-IP Lite; die Karte kennzeichnet ungefaehre Standorte und begrenzte Ereignisquellen.
- Verwendet eine vereinfachte Natural-Earth-Weltkarte und nennt die Datenquellen direkt im Dashboard.

## 0.28.17 – Lesbare Ergebnisse und Kontrast

- Ersetzt rohe JSON-Ausgaben in Reputation, Diagnose, Schutzverwaltung und CMS-Pruefungen durch strukturierte, begrenzte Ergebnisfelder.
- Erhoeht Textkontraste in Hinweisen, Statusfeldern, Ergebnisdetails und Protokollbloecken.
- Entfernt die Opazitaetsanimation beim Seitenwechsel, damit Inhalte sofort vollstaendig lesbar sind.
