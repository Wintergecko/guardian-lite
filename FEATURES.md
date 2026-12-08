# Weitere Features nach 0.28.65

Der umfassende Funktionsvergleich steht in [FUNKTIONSUEBERSICHT.md](FUNKTIONSUEBERSICHT.md). Ergaenzend zu den dortigen Funktionsluecken bleiben folgende eigenstaendige Guardian-Verbesserungen offen:

Diese Punkte sind Vorschlaege aus der Code- und Ablaufpruefung, keine bereits implementierten Funktionen.

| Prioritaet | Feature | Nutzen / konkrete Luecke |
|---|---|---|
| Hoch | Hersteller-Pruefsummen weiterer CMS | Joomla-Core-Teilpruefung mit unabhängiger, nicht signierter Drittanbieter-Hashliste ist umgesetzt; WordPress-Core, WordPress.org-Plugins und passende Theme-Archive geprueft. Offizielle/signierte Joomla-/Magento-Quellen, Magento-Pruefung und signierte Good-File-Pakete fehlen. Keine automatische Reparatur aus Pruefergebnissen |
| Hoch | CMS-Datenbankreinigung mit sicherem Backup und Rollback | Read-only ClamAV-Streams fuer WordPress/Joomla/Magento; Herstellersignaturen, Datenbankbereinigung, Backup und Rollback fehlen |
| Hoch | Plesk-weite priorisierte Allowlist und Greylist | Guardian-IP-Ausnahmen verhindern nur kuenftige Guardian-Sperren; sie schalten keine Firewall frei. Eine echte Whitelist-Prioritaet und Greylist brauchen einen dokumentierten Plesk-Mechanismus und Integrationstests gegen Systemrichtlinien |
| Hoch | Baseline-/Backup-Aufbewahrung und Speicheranzeige | Speicheranzeige, manuelle Aufbewahrungsvorschau mit bestaetigter Einmal-Bereinigung und 128-MiB-Baseline-Quote je Domain umgesetzt. Die UI zeigt Quellscan, Adminfreigabe sowie Baseline-ID und Good-File-Hash reparierter Dateien. Backups ausserhalb der verwalteten PHP-/WAF-Metadaten fehlen |
| Hoch | Cronjob-Regelausbau und Verifikation | Read-only Heuristiken plus optionale lokale ClamAV-Signaturen einschliesslich `/etc/anacrontab` sind umgesetzt; echte Plesk-Tests auf weiteren Distributionen fehlen |
| Hoch | Echte Plesk-Testmatrix | Reproduzierbare VPS-Tests mit installierten Plesk-Versionen, Debian/Ubuntu/AlmaLinux und mehreren PHP-Handlern; aktuell nicht automatisiert nachgewiesen |
| Hoch | Transaktionale Service-Rollouts | Aenderungen mit vorher/nachher Diff, FPM-/WAF-Gesundheitsprobe und zeitgesteuerter Ruecknahme, falls ein Betreiber den Rollout nicht bestaetigt |
| Mittel | PHP-/FPM-Zuordnung pro Domain | Vor einer Handler-Aktivierung alle betroffenen Domains anzeigen und gezielte Handler-/TuxCare-Unterstuetzung ergaenzen |
| Mittel | Erweiterte Bot-Pfadprofile | Festes WordPress-, Joomla- und allgemeines Login-Profil mit API-Ausnahmen umgesetzt; generische HTTP-Challenge und frei konfigurierbare Profile fehlen |
| Mittel | Reputationsbewertung mit nachvollziehbarer Freigabe | WAF-/Fail2Ban-Ereignisse mit AbuseIPDB-Ergebnissen verknuepfen; Allowlist und Freigabe vor Sperren, statt pauschalem automatischem Blockieren |
| Mittel | Konfigurierbare Warnereignisse und sichere Webhooks | E-Mail-Outbox mit Wiederholungen ist umgesetzt; Ereignisfilter, feste authentifizierte Webhook-Ziele und Zustellstatus ausserhalb des lokalen Mailtransports fehlen |
| Mittel | Zentraler Audit-Verlauf | Lokales hashverkettetes Journal fuer Manager-Schreibaktionen mit Plesk-Akteur, Vorher/Nachher-Fingerprints, Backup-IDs und verifizierbarem JSON-Export umgesetzt; automatischer externer Append-only-Sink und Guardian-Helper-/Firewall-Aktionen fehlen |
| Mittel | Dateiwache fuer groessere Installationen | Watch-Budget je Domain, Abdeckungs-/Heartbeat-Anzeige, persistenter Watch-Neuaufbau und sofort eingereihter Vollscan nach bis zu drei Queue-Ueberlaeufen pro Stunde umgesetzt; danach bleibt der Status eingeschraenkt. fanotify und groessere Abdeckung fehlen |
| Niedrig | Benachrichtigungen/Webhooks | Ereignisse in vorhandene Betriebswerkzeuge integrieren; Geheimnisse und Zielhosts strikt begrenzen |
| Erledigt | Admin-Tool-Erkennung ausbauen | v0.28.63 ergaenzt phpPgAdmin, SQL Buddy, SQLiteManager und phpLDAPadmin mit versionierten Installationspfaden sowie positiven und negativen Fixtures. Die begrenzte read-only Erkennung loescht oder repariert keine Datei. |

Lokaler signaturgebundener RapidScan-Cache, gestreamte ClamAV-Datenbankscans fuer WordPress/Joomla/Magento und ein lokaler Cron-Datei-Signaturscan sind umgesetzt. Die Datenbank- und Cron-Scans veraendern keine Inhalte. Sichere Datenbank-Backups und Rollback vor einer kuenftigen Bereinigung fehlen. Ein proprietaerer AI-Bolit-Nachbau ist nicht vorgesehen. Cloud-Hash-Reputation benoetigt eine eigene Datenschutz-/Anbieterfreigabe. Eine Firewall-Allowlist benoetigt zuerst Plesk-Regelprioritaetstests, damit Freigaben Deny-Regeln sicher uebersteuern.

Technische Grundlage fuer Hersteller-Pruefsummen: [WP-CLI core verify-checksums](https://developer.wordpress.org/cli/commands/core/verify-checksums/) vergleicht WordPress-Core-Dateien mit WordPress.org-Pruefsummen, ohne WordPress dafuer zu laden. Der [WordPress.org Theme API](https://developer.wordpress.org/reference/functions/themes_api/) liefert Versionsinformationen und Download-Archive; Guardian vergleicht die passende Theme-Version und kennzeichnet sie ausdruecklich als nicht signierten Nachweis. Premium-Erweiterungen und angepasste Dateien benoetigen eigene Vertrauensquellen.
