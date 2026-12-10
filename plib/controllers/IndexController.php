<?php
/** Guardian Lite: Plesk administrator-only actions with CSRF checks. */
class IndexController extends pm_Controller_Action
{
    protected $_accessLevel = 'admin';
    private const GUARDIAN_VERSION = '0.28.78';
    private const MAX_GLOBAL_SCAN_DOMAINS = 100;
    private const SCAN_PROFILES = ['standard', 'low-impact'];
    private const LAST_MALWARE_ACTION_KEY = 'guardian_malware_last_action_v1';
    private const MANAGEMENT_FLASH_KEY = 'guardian_management_action_flash';
    private const DEFAULT_UPDATE_REPO = 'Wintergecko/guardian-lite';
    private const LAST_UPDATE_KEY = 'guardian_update_last_check_v1';

    public static function parseWafEngineMode($output)
    {
        if (!is_string($output)) {
            return 'unknown';
        }
        $patterns = [
            '/\[\s*waf[-_ ]rule[-_ ]engine\s*\]\s*(on|off|detection[-_ ]?only)\b/i',
            '/(?:waf[-_ ]rule[-_ ]engine|rule[-_ ]engine|mode|modus)\s*[:=]\s*(on|off|detection[-_ ]?only)\b/i',
        ];
        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $output, $match)) {
                $mode = strtolower(str_replace(['-', '_', ' '], '', $match[1]));
                return in_array($mode, ['on', 'off', 'detectiononly'], true) ? $mode : 'unknown';
            }
        }
        return 'unknown';
    }

    public function init()
    {
        parent::init();
        if (!pm_Session::getClient()->isAdmin() || pm_Session::isImpersonated()) {
            throw new pm_Exception('Nur direkte Plesk-Administrator-Sitzungen sind erlaubt.');
        }
        $this->view->pageTitle = 'Sentinel Security';
    }

    private function csrfToken()
    {
        if (!isset($_SESSION['guardian_lite_csrf']) || !is_string($_SESSION['guardian_lite_csrf'])) {
            $_SESSION['guardian_lite_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['guardian_lite_csrf'];
    }

    private function verifyPost()
    {
        if (!$this->getRequest()->isPost()) {
            throw new pm_Exception('POST erforderlich.');
        }
        $token = (string)$this->getRequest()->getPost('csrf', '');
        if (!hash_equals($this->csrfToken(), $token)) {
            throw new pm_Exception('CSRF-Token ungueltig. Seite erneut laden.');
        }
    }

    private function isDomainKnown($name)
    {
        return is_string($name) && in_array($name, $this->hostedDomainNames(), true);
    }

    private function hostedDomainNames()
    {
        $names = [];
        foreach (pm_Domain::getAllDomains() as $domain) {
            if (!$domain->hasHosting()) {
                continue;
            }
            $name = $domain->getName();
            if (is_string($name) && strlen($name) <= 253 &&
                preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i', $name)) {
                $names[] = $name;
            }
        }
        $names = array_values(array_unique($names));
        sort($names, SORT_NATURAL | SORT_FLAG_CASE);
        return $names;
    }

    private function helper(array $args, $stdin = '')
    {
        if (!is_string($stdin) || strlen($stdin) > 65536) {
            throw new RuntimeException('Scan-Auftrag ist zu gross.');
        }
        $result = pm_ApiCli::callSbin('guardian-helper', $args, pm_ApiCli::RESULT_FULL, [], $stdin);
        $data = json_decode(isset($result['stdout']) ? $result['stdout'] : '', true);
        if (!is_array($data)) {
            throw new RuntimeException('Ungueltige Antwort des Guardian-Helfers.');
        }
        if (!empty($result['code']) || empty($data['ok'])) {
            throw new RuntimeException(isset($data['error']) ? $data['error'] : 'Guardian-Helfer konnte den Auftrag nicht ausfuehren.');
        }
        return $data;
    }

    private function dockerHelper(array $args, $stdin = '')
    {
        if (!is_string($stdin) || strlen($stdin) > 524288) {
            throw new RuntimeException('Docker-Konfiguration ist zu gross.');
        }
        $result = pm_ApiCli::callSbin('guardian-docker', $args, pm_ApiCli::RESULT_FULL, [], $stdin);
        $data = json_decode(isset($result['stdout']) ? $result['stdout'] : '', true);
        if (!is_array($data) || !empty($result['code']) || empty($data['ok'])) {
            throw new RuntimeException(is_array($data) && isset($data['error'])
                ? (string)$data['error'] : 'Docker-Verwaltung nicht erreichbar.');
        }
        return $data;
    }

    private function updater(array $args)
    {
        $started = microtime(true);
        $debugStage = isset($args[0]) && in_array($args[0], ['check', 'apply'], true)
            ? ($args[0] === 'check' ? 'check' : 'install') : '';
        try {
            $result = pm_ApiCli::callSbin('guardian-updater', $args, pm_ApiCli::RESULT_FULL);
        } catch (\Throwable $e) {
            if ($debugStage !== '') { $this->logUpdaterDebug($debugStage, true, $started); }
            throw $e;
        }
        $data = json_decode(isset($result['stdout']) ? $result['stdout'] : '', true);
        if (!is_array($data) || !empty($result['code']) || empty($data['ok'])) {
            if ($debugStage !== '') { $this->logUpdaterDebug($debugStage, true, $started); }
            throw new RuntimeException(is_array($data) && !empty($data['error'])
                ? (string)$data['error'] : 'Guardian-Updater nicht erreichbar.');
        }
        if ($debugStage !== '') { $this->logUpdaterDebug($debugStage, false, $started); }
        return $data;
    }

    private function logUpdaterDebug($stage, $failed, $started)
    {
        try {
            $elapsed = max(0, (int)round((microtime(true) - $started) * 1000));
            $this->helper(['debug-event', $stage, $failed ? '1' : '0', (string)$elapsed]);
        } catch (\Throwable $ignored) {
            // Diagnostics must never change the updater result.
        }
    }

    private function manager($request = null)
    {
        // Plesk >= 18.0.55 supports stdin; API secrets never enter process arguments.
        if (is_array($request)) {
            try {
                $actor = pm_Session::getClient()->getProperty('login');
                $request['actor'] = is_string($actor) ? $actor : 'plesk-admin';
            } catch (\Throwable $ignored) {
                $request['actor'] = 'plesk-admin';
            }
        }
        $stdin = $request === null ? '' : json_encode($request, JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($stdin) || strlen($stdin) > 16384) {
            throw new RuntimeException('Verwaltungsanfrage ungueltig oder zu gross.');
        }
        $result = pm_ApiCli::callSbin('guardian-manager', [$request === null ? 'status' : 'request'],
                                    pm_ApiCli::RESULT_FULL, [], $stdin);
        $data = json_decode($result['stdout'] ?? '', true);
        if (!is_array($data) || !empty($result['code']) || empty($data['ok'])) {
            throw new RuntimeException(is_array($data) ? ($data['error'] ?? 'Verwaltungsaktion fehlgeschlagen.') : 'Guardian-Verwaltung nicht erreichbar.');
        }
        return $data;
    }

    private function managementReturnTab($operation)
    {
        $more = ['php-backup', 'php-restore', 'runtime-set', 'runtime-install', 'waf-preview',
            'waf-set', 'waf-engine', 'waf-restore', 'nginx-rate-preview', 'nginx-rate-set',
            'nginx-rate-restore', 'reputation', 'bots-set', 'crs-stage', 'crs-activate', 'crs-rollback'];
        $malware = ['ignore-add', 'ignore-remove', 'global-ignore-add', 'global-ignore-remove',
            'baseline-create', 'baseline-delete', 'repair-set', 'repair', 'repair-rollback',
            'cron-audit', 'wp-checksum-audit', 'wp-plugin-checksum-audit', 'wp-theme-checksum-audit',
            'joomla-checksum-audit', 'wp-db-scan', 'wp-db-clamav-scan', 'cms-db-clamav-scan',
            'job-delete', 'jobs-delete-finished'];
        if (in_array($operation, $more, true)) { return 'more'; }
        if (in_array($operation, $malware, true)) { return 'malware'; }
        return 'settings';
    }

    public function manageAction()
    {
        $this->verifyPost();
        $post = $this->getRequest();
        $operation = (string)$post->getPost('operation', '');
        $allowed = ['php-backup', 'php-restore', 'runtime-set', 'runtime-install', 'waf-preview',
                    'waf-set', 'waf-engine', 'waf-restore', 'nginx-rate-preview', 'nginx-rate-set', 'nginx-rate-restore',
                    'cloud-save', 'reputation', 'ignore-add', 'ignore-remove',
                    'global-ignore-add', 'global-ignore-remove', 'baseline-create', 'baseline-delete',
                    'repair-set', 'repair', 'repair-rollback', 'bots-set', 'diagnostics', 'cron-audit',
                    'wp-checksum-audit', 'wp-plugin-checksum-audit', 'joomla-checksum-audit', 'wp-db-scan', 'wp-db-clamav-scan', 'cms-db-clamav-scan',
                    'backup-delete', 'retention-preview', 'retention-prune'];
        $allowed = array_merge($allowed, ['wp-theme-checksum-audit', 'crs-stage', 'crs-activate', 'crs-rollback',
                                          'job-delete', 'jobs-delete-finished']);
        if (!in_array($operation, $allowed, true)) {
            throw new pm_Exception('Unbekannte Verwaltungsaktion.');
        }
        $request = ['action' => $operation];
        foreach (['domain', 'version', 'mode', 'profile', 'sha256', 'backup', 'baseline_id', 'jobid', 'ip', 'scope',
                  'abuseipdb_key', 'turnstile_sitekey', 'turnstile_secret'] as $key) {
            $value = $post->getPost($key, '');
            if (!is_string($value) || strlen($value) > 254) {
                throw new pm_Exception('Ungueltiges Eingabefeld.');
            }
            if ($value !== '') { $request[$key] = trim($value); }
        }
        $paths = $post->getPost('paths', '');
        if (!is_string($paths) || strlen($paths) > 4000) {
            throw new pm_Exception('Pfadliste ist zu lang (maximal 4000 Zeichen).');
        }
        if ($paths !== '') { $request['paths'] = $paths; }
        if (isset($request['domain']) && !$this->isDomainKnown($request['domain'])) {
            throw new pm_Exception('Unbekannte gehostete Domain.');
        }
        foreach (['limit', 'index', 'days'] as $key) {
            $value = $post->getPost($key, '');
            if ($value !== '') {
                if (!is_string($value) || !preg_match('/^\d{1,5}$/D', $value)) {
                    throw new pm_Exception('Ungueltiger Zahlenwert.');
                }
                $request[$key] = (int)$value;
            }
        }
        if (isset($request['days']) && ($request['days'] < 30 || $request['days'] > 3650)) {
            throw new pm_Exception('Aufbewahrungsdauer muss zwischen 30 und 3650 Tagen liegen.');
        }
        foreach (['trusted', 'consent', 'clear', 'http_probe'] as $key) {
            $request[$key] = $post->getPost($key, '') === '1';
        }
        try {
            $result = $this->manager($request);
            $record = ['ok' => true, 'operation' => $operation, 'at' => time(), 'result' => $result['result'] ?? []];
        } catch (\Throwable $e) {
            $record = ['ok' => false, 'operation' => $operation, 'at' => time(), 'error' => substr($e->getMessage(), 0, 300)];
        }
        $requestedTab = (string)$post->getPost('return_tab', '');
        $allowedTabs = ['overview', 'incidents', 'firewall', 'malware', 'more', 'docker', 'settings'];
        $returnTab = in_array($requestedTab, $allowedTabs, true)
            ? $requestedTab : $this->managementReturnTab($operation);
        $record['return_tab'] = $returnTab;
        // Keep the sanitized response for the redirect in this administrator's session.
        $_SESSION[self::MANAGEMENT_FLASH_KEY] = $record;
        $this->redirect(pm_Context::getBaseUrl() . '#guardian-tab-' . $returnTab);
    }

    public function managementExportAction()
    {
        $data = $this->manager();
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $this->getResponse()->setHeader('Content-Type', 'application/json; charset=UTF-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="guardian-diagnostics.json"', true)
            ->setHeader('Cache-Control', 'no-store', true)
            ->setBody(json_encode($data['diagnostics'] ?? [], JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    public function managementAuditExportAction()
    {
        $data = $this->manager(['action' => 'audit-export']);
        $audit = $data['result'] ?? [];
        if (!is_array($audit) || empty($audit['ok']) || !is_array($audit['entries'] ?? null)) {
            throw new pm_Exception('Audit-Protokoll kann nicht verifiziert exportiert werden.');
        }
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $this->getResponse()->setHeader('Content-Type', 'application/json; charset=UTF-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="guardian-config-audit.json"', true)
            ->setHeader('Cache-Control', 'no-store', true)
            ->setBody(json_encode($audit, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    private function updateRepository()
    {
        $saved = trim((string)pm_Settings::get('guardian_update_repo'));
        return $saved !== '' ? $saved : self::DEFAULT_UPDATE_REPO;
    }

    // Keep the last check visible after Plesk redirects or a PHP session renewal.
    // No access tokens are stored: these are public GitHub release metadata only.
    private function getLastUpdateCheck()
    {
        $raw = (string)pm_Settings::get(self::LAST_UPDATE_KEY);
        if ($raw === '' || strlen($raw) > 4096) {
            return [];
        }
        $record = json_decode($raw, true);
        return is_array($record) && isset($record['checked_at']) && is_int($record['checked_at'])
            ? $record : [];
    }

    private function storeUpdateCheck($repo, $status, $result = null, $error = '')
    {
        $record = [
            'repo' => $repo,
            'checked_at' => time(),
            'status' => $status,
            'result' => is_array($result) ? $result : null,
            'error' => substr((string)$error, 0, 300),
        ];
        $data = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($data) || strlen($data) > 4096) {
            throw new pm_Exception('Updater-Pruefergebnis konnte nicht gespeichert werden.');
        }
        pm_Settings::set(self::LAST_UPDATE_KEY, $data);
    }

    private function redirectToUpdates()
    {
        $this->redirect(pm_Context::getBaseUrl() . '#guardian-tab-updates');
    }

    public function updateRepoAction()
    {
        $this->verifyPost();
        $repo = trim((string)$this->getRequest()->getPost('repo', ''));
        // Accept a GitHub repository URL as well as owner/repo. Never accept arbitrary hosts.
        if (preg_match('~^https://github\\.com/~i', $repo)) {
            $parts = parse_url($repo);
            if (!is_array($parts) || strcasecmp((string)($parts['host'] ?? ''), 'github.com') !== 0
                || isset($parts['user']) || isset($parts['pass']) || isset($parts['port'])
                || isset($parts['query']) || isset($parts['fragment'])) {
                throw new pm_Exception('Bitte eine reine GitHub-Repository-URL ohne Parameter verwenden.');
            }
            $repo = trim((string)($parts['path'] ?? ''), '/');
            if (substr($repo, -4) === '.git') {
                $repo = substr($repo, 0, -4);
            }
        }
        if ($repo === '' || !preg_match('~^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$~D', $repo)
            || strpos($repo, '..') !== false || strpos($repo, '/.') !== false
            || substr($repo, -1) === '.') {
            throw new pm_Exception('Bitte Wintergecko/guardian-lite oder https://github.com/Wintergecko/guardian-lite eingeben.');
        }
        pm_Settings::set('guardian_update_repo', $repo);
        if ((string)pm_Settings::get('guardian_update_repo') !== $repo) {
            throw new pm_Exception('Updater-Repository konnte nicht gespeichert werden. Bitte Plesk-Protokoll pruefen.');
        }
        pm_Settings::set(self::LAST_UPDATE_KEY, '');
        $this->_status->addMessage('info', 'GitHub-Repository fuer Updates gespeichert.');
        $this->redirectToUpdates();
    }

    public function updateCheckAction()
    {
        $this->verifyPost();
        $repo = $this->updateRepository();
        try {
            $result = $this->updater(['check', $repo, self::GUARDIAN_VERSION]);
            $this->storeUpdateCheck($repo, 'checked', $result);
        } catch (\Throwable $e) {
            // Show the actual network, GitHub or helper error in the Updates tab.
            $this->storeUpdateCheck($repo, 'error', null, $e->getMessage());
        }
        $this->redirectToUpdates();
    }

    public function updateApplyAction()
    {
        $this->verifyPost();
        $repo = $this->updateRepository();
        $check = $this->getLastUpdateCheck();
        $result = isset($check['result']) ? $check['result'] : null;
        // Re-check the release before applying; stale checks cannot trigger an update.
        if (($check['status'] ?? '') !== 'checked' || ($check['repo'] ?? '') !== $repo
            || time() - (int)($check['checked_at'] ?? 0) > 1800
            || !is_array($result) || empty($result['newer']) || $repo !== ($result['repo'] ?? '')
            || !preg_match('/^\d+\.\d+\.\d+$/D', (string)($result['latest'] ?? ''))
            || !preg_match('/^[a-f0-9]{64}$/D', (string)($result['sha256'] ?? ''))) {
            throw new pm_Exception('Zuerst erneut nach Updates suchen (Pruefung maximal 30 Minuten alt).');
        }
        try {
            $this->updater(['apply', $repo, self::GUARDIAN_VERSION,
                (string)$result['latest'], (string)$result['sha256']]);
            $this->storeUpdateCheck($repo, 'installing');
        } catch (\Throwable $e) {
            $this->storeUpdateCheck($repo, 'error', null, 'Update konnte nicht gestartet werden: ' . $e->getMessage());
        }
        $this->redirectToUpdates();
    }

    public function indexAction()
    {
        $this->view->management = [];
        $this->view->managementError = '';
        $managementResult = $_SESSION[self::MANAGEMENT_FLASH_KEY] ?? [];
        unset($_SESSION[self::MANAGEMENT_FLASH_KEY]);
        $this->view->managementResult = is_array($managementResult) ? $managementResult : [];
        try {
            $this->view->management = $this->manager();
        } catch (\Throwable $e) {
            $this->view->managementError = $e->getMessage();
        }
        $this->view->csrf = $this->csrfToken();
        $this->view->baseUrl = pm_Context::getBaseUrl();
        $this->view->helperError = null;
        $this->view->overview = [];
        $this->view->scan = null;
        $this->view->history = [];
        $this->view->schedules = [];
        $this->view->malwareAction = null;
        $lastAction = json_decode((string)pm_Settings::get(self::LAST_MALWARE_ACTION_KEY), true);
        if (is_array($lastAction) && isset($lastAction['at']) && is_numeric($lastAction['at'])
            && time() - (int)$lastAction['at'] < 86400) {
            $this->view->malwareAction = $lastAction;
        }
        $this->view->watch = [];
        $this->view->realtime = [];
        $this->view->incidents = [];
        $this->view->alerts = ['enabled' => false, 'recipient' => ''];
        $this->view->alertDelivery = ['pending' => 0, 'failed' => 0, 'error' => ''];
        $this->view->waf = [];
        $this->view->wafError = null;
        $this->view->domains = [];
        $this->view->domainStatus = [];
        $this->view->scanSelectedDomain = '';
        $this->view->updateRepo = $this->updateRepository();
        $this->view->updateResult = null;
        $this->view->updateCheckAt = null;
        $this->view->updateCheckStatus = '';
        $this->view->updateCheckError = '';
        $lastCheck = $this->getLastUpdateCheck();
        if (($lastCheck['repo'] ?? '') === $this->view->updateRepo
            && time() - (int)$lastCheck['checked_at'] < 86400) {
            $this->view->updateCheckAt = (int)$lastCheck['checked_at'];
            $this->view->updateCheckStatus = (string)($lastCheck['status'] ?? '');
            $this->view->updateCheckError = (string)($lastCheck['error'] ?? '');
            $this->view->updateResult = isset($lastCheck['result']) && is_array($lastCheck['result'])
                ? $lastCheck['result'] : null;
        }
        $this->view->updateState = [];
        $this->view->updateError = null;
        try {
            $updateStatus = $this->updater(['status']);
            $this->view->updateState = isset($updateStatus['state']) ? $updateStatus['state'] : [];
        } catch (Exception $e) {
            $this->view->updateError = $e->getMessage();
        }

        try {
            $status = $this->helper(['status']);
            $this->view->overview = isset($status['services']) ? $status['services'] : [];
            $this->view->scan = isset($status['scan']) ? $status['scan'] : null;
            $this->view->scanQueue = isset($status['scan_queue']) ? $status['scan_queue'] : ['count' => 0, 'jobs' => []];
            $this->view->history = isset($status['history']) ? $status['history'] : [];
            $this->view->schedules = isset($status['schedules']) ? $status['schedules'] : [];
            $this->view->watch = isset($status['watch']) ? $status['watch'] : [];
            $this->view->realtime = isset($status['realtime']) ? $status['realtime'] : [];
            $this->view->incidents = isset($status['incidents']) ? $status['incidents'] : [];
            $this->view->alerts = isset($status['alerts']) ? $status['alerts'] : ['enabled' => false, 'recipient' => ''];
            $this->view->alertDelivery = isset($status['alert_delivery']) ? $status['alert_delivery'] : $this->view->alertDelivery;
            $reportId = (string)$this->getRequest()->getQuery('report', '');
            if (preg_match('/^[a-f0-9]{32}$/', $reportId)) {
                $report = $this->helper(['report', $reportId]);
                $this->view->scan = isset($report['report']) ? $report['report'] : null;
            }
        } catch (Exception $e) {
            $this->view->helperError = $e->getMessage();
        }
        try {
            $result = pm_ApiCli::call('server_pref', ['--show-web-app-firewall'], pm_ApiCli::RESULT_FULL);
            if (!empty($result['code'])) {
                throw new RuntimeException(trim((string)$result['stderr']));
            }
            $output = trim((string)$result['stdout']);
            $this->view->waf = ['detail' => $output, 'mode' => self::parseWafEngineMode($output)];
        } catch (Exception $e) {
            $this->view->wafError = $e->getMessage();
        }
        try {
            foreach (pm_Domain::getAllDomains() as $domain) {
                if (!$domain->hasHosting()) {
                    continue;
                }
                $name = $domain->getName();
                if (is_string($name) && strlen($name) <= 253 &&
                    preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i', $name)) {
                    $this->view->domains[] = $name;
                }
            }
            $this->view->domains = array_values(array_unique($this->view->domains));
            sort($this->view->domains, SORT_NATURAL | SORT_FLAG_CASE);
            $remembered = (string)pm_Settings::get('guardian_scan_selected_domain');
            $this->view->scanSelectedDomain = in_array($remembered, $this->view->domains, true) ? $remembered : '';
            $this->view->domainStatus = [];
            try {
                $statusData = $this->manager(['action' => 'domain-status', 'domains' => $this->view->domains]);
                $this->view->domainStatus = isset($statusData['result']['domains']) && is_array($statusData['result']['domains'])
                    ? $statusData['result']['domains'] : [];
            } catch (Exception $e) {
                $this->view->domainStatus = [];
            }
        } catch (Exception $e) {
            $this->view->helperError = 'Domainliste konnte nicht gelesen werden: ' . $e->getMessage();
        }
    }

    // Persist the most recent scan/schedule result because Plesk may not show
    // global status messages after a redirect into a JavaScript tab.
    private function storeMalwareAction($operation, $domain, $ok, $message)
    {
        $record = [
            'operation' => $operation,
            'domain' => $domain,
            'ok' => (bool)$ok,
            'message' => substr((string)$message, 0, 240),
            'at' => time(),
        ];
        pm_Settings::set(self::LAST_MALWARE_ACTION_KEY,
            json_encode($record, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    private function redirectToMalware()
    {
        $this->redirect(pm_Context::getBaseUrl() . '#guardian-tab-malware');
    }

    private function finishMalwareAction($operation, $domain, $args, $message, $stdin = '')
    {
        try {
            $result = $this->helper($args, $stdin);
            if ($operation === 'scan') {
                if (!preg_match('/^[a-f0-9]{32}$/', (string)($result['id'] ?? ''))
                    || !in_array($result['status'] ?? '', ['queued', 'running'], true)
                    || ($result['requested_scan_profile'] ?? '') !== ($args[2] ?? '')) {
                    throw new RuntimeException('Scan-Auftrag konnte nicht bestaetigt werden.');
                }
                $message = ($result['status'] === 'queued')
                    ? 'Malware-Scan fuer ' . $domain . ' wurde in die FIFO-Warteschlange eingereiht.'
                    : 'Malware-Scan fuer ' . $domain . ' wurde gestartet.';
            }
            if ($operation === 'scan-bulk') {
                $scanRequest = json_decode($stdin, true);
                $expectedDomains = is_array($scanRequest) ? ($scanRequest['domains'] ?? null) : null;
                $expectedProfile = is_array($scanRequest) ? ($scanRequest['profile'] ?? null) : null;
                $jobs = $result['jobs'] ?? null;
                if (!is_array($expectedDomains) || !in_array($expectedProfile, self::SCAN_PROFILES, true) ||
                    ($result['scan_profile'] ?? '') !== $expectedProfile || !is_array($jobs) ||
                    count($expectedDomains) < 1 || count($expectedDomains) > self::MAX_GLOBAL_SCAN_DOMAINS ||
                    (int)($result['requested'] ?? -1) !== count($expectedDomains) || count($jobs) !== count($expectedDomains)) {
                    throw new RuntimeException('Globaler Scanauftrag konnte nicht bestaetigt werden.');
                }
                $expected = array_fill_keys($expectedDomains, true);
                $seen = [];
                $new = 0;
                $existing = 0;
                foreach ($jobs as $job) {
                    if (!is_array($job) || !preg_match('/^[a-f0-9]{32}$/', (string)($job['id'] ?? '')) ||
                        !is_string($job['domain'] ?? null) || !isset($expected[$job['domain']]) || isset($seen[$job['domain']]) ||
                        !in_array($job['status'] ?? '', ['queued', 'running'], true) ||
                        !array_key_exists('duplicate', $job) || !is_bool($job['duplicate'])) {
                        throw new RuntimeException('Globaler Scanauftrag konnte nicht bestaetigt werden.');
                    }
                    $seen[$job['domain']] = true;
                    if ($job['duplicate']) { $existing++; } else { $new++; }
                }
                if (count($seen) !== count($expected)) {
                    throw new RuntimeException('Globaler Scanauftrag konnte nicht vollstaendig bestaetigt werden.');
                }
                $message = 'Scanauftraege fuer ' . count($expectedDomains) . ' Domains: ' . $new .
                    ' neu eingereiht, ' . $existing . ' bereits aktiv oder wartend.';
            }
            if ($operation === 'schedule') {
                // Do not claim success if the helper acknowledged a different domain/state.
                $expected = $args[2] === 'on';
                if (($result['domain'] ?? '') !== $domain
                    || !isset($result['enabled']) || (bool)$result['enabled'] !== $expected
                    || !isset($result['interval_hours'])
                    || (int)$result['interval_hours'] !== (int)$args[3]) {
                    throw new RuntimeException('Scan-Planung konnte nicht bestaetigt werden.');
                }
            }
            $this->storeMalwareAction($operation, $domain, true, $message);
            $this->_status->addMessage('info', $message);
        } catch (Exception $e) {
            $error = $e->getMessage();
            $this->storeMalwareAction($operation, $domain, false, $error);
            $this->_status->addMessage('error', $error);
        }
        $this->redirectToMalware();
    }

    private function finishAction($args, $message)
    {
        try {
            $this->helper($args);
            $this->_status->addMessage('info', $message);
        } catch (Exception $e) {
            $this->_status->addMessage('error', $e->getMessage());
        }
        $this->redirect(pm_Context::getBaseUrl());
    }

    public function scanAction()
    {
        $this->verifyPost();
        $domain = (string)$this->getRequest()->getPost('domain', '');
        $profile = (string)$this->getRequest()->getPost('profile', 'standard');
        if (!$this->isDomainKnown($domain)) {
            throw new pm_Exception('Unbekannte Domain.');
        }
        if (!in_array($profile, self::SCAN_PROFILES, true)) {
            throw new pm_Exception('Ungueltiges Malware-Scan-Ressourcenprofil.');
        }
        pm_Settings::set('guardian_scan_selected_domain', $domain);
        $this->finishMalwareAction('scan', $domain, ['scan-start', $domain, $profile], 'Malware-Scan fuer ' . $domain . ' gestartet.');
    }

    public function scanBulkAction()
    {
        $this->verifyPost();
        $available = $this->hostedDomainNames();
        $profile = (string)$this->getRequest()->getPost('profile', 'standard');
        if (!in_array($profile, self::SCAN_PROFILES, true)) {
            throw new pm_Exception('Ungueltiges Malware-Scan-Ressourcenprofil.');
        }
        $allDomains = (string)$this->getRequest()->getPost('all_domains', '') === '1';
        $selected = $this->getRequest()->getPost('domains', []);
        if ($allDomains) {
            $domains = $available;
        } else {
            if (!is_array($selected) || !$selected) {
                throw new pm_Exception('Bitte mindestens eine Domain fuer den Scan-Auftrag auswaehlen.');
            }
            $domains = [];
            foreach ($selected as $name) {
                if (!is_string($name) || !in_array($name, $available, true) || in_array($name, $domains, true)) {
                    throw new pm_Exception('Die Domain-Auswahl fuer den Scan-Auftrag ist ungueltig.');
                }
                $domains[] = $name;
            }
        }
        if (!$domains || count($domains) > self::MAX_GLOBAL_SCAN_DOMAINS) {
            throw new pm_Exception('Ein globaler Scan-Auftrag umfasst maximal ' . self::MAX_GLOBAL_SCAN_DOMAINS . ' gehostete Domains.');
        }
        $stdin = json_encode(['domains' => $domains, 'profile' => $profile], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($stdin)) {
            throw new pm_Exception('Domain-Auswahl fuer Scan-Auftrag kann nicht verarbeitet werden.');
        }
        $this->finishMalwareAction('scan-bulk', count($domains) . ' Domains', ['scan-start-many'],
            'Globaler Scanauftrag wurde vorbereitet.', $stdin);
    }

    public function scanQueueControlAction()
    {
        $this->verifyPost();
        $mode = (string)$this->getRequest()->getPost('mode', '');
        if (!in_array($mode, ['pause', 'resume'], true)) {
            throw new pm_Exception('Ungueltige Warteschlangenaktion.');
        }
        try {
            $paused = $mode === 'pause';
            $result = $this->helper(['scan-queue-' . $mode]);
            $queue = $result['queue'] ?? null;
            if (($result['paused'] ?? null) !== $paused || !is_array($queue) || ($queue['paused'] ?? null) !== $paused) {
                throw new RuntimeException('Status der Scan-Warteschlange konnte nicht bestaetigt werden.');
            }
            $this->_status->addMessage('info', $paused
                ? 'Warteschlange pausiert. Der laufende Scan wird noch abgeschlossen.'
                : 'Warteschlange fortgesetzt. Ausstehende Scans werden wieder gestartet.');
        } catch (Exception $e) {
            $this->_status->addMessage('error', $e->getMessage());
        }
        $this->redirectToMalware();
    }

    public function scheduleAction()
    {
        $this->verifyPost();
        $domain = (string)$this->getRequest()->getPost('domain', '');
        $mode = (string)$this->getRequest()->getPost('mode', '');
        $interval = (string)$this->getRequest()->getPost('interval_hours', '24');
        if (!$this->isDomainKnown($domain) || !in_array($mode, ['on', 'off'], true)
            || !in_array($interval, ['24', '168', '720'], true)) {
            throw new pm_Exception('Ungueltige Scan-Planung.');
        }
        pm_Settings::set('guardian_scan_selected_domain', $domain);
        $intervalLabels = ['24' => 'taeglich', '168' => 'woechentlich', '720' => 'alle 30 Tage'];
        $message = 'Scan-Planung fuer ' . $domain . ' ' . ($mode === 'on'
            ? 'gesetzt (' . $intervalLabels[$interval] . ').' : 'deaktiviert.');
        $this->finishMalwareAction('schedule', $domain,
            ['schedule-set', $domain, $mode, $interval], $message);
    }

    public function quarantineAction()
    {
        $this->verifyPost();
        $this->findingAction('quarantine', 'Datei wurde in die Quarantaene verschoben.');
    }

    public function restoreAction()
    {
        $this->verifyPost();
        $this->findingAction('restore', 'Datei wiederhergestellt. Achtung: moeglicherweise infiziert!');
    }

    private function findingAction($command, $message)
    {
        $jobid = (string)$this->getRequest()->getPost('jobid', '');
        $index = (string)$this->getRequest()->getPost('index', '');
        if (!preg_match('/^[a-f0-9]{32}$/', $jobid) || !preg_match('/^\d{1,3}$/', $index)) {
            throw new pm_Exception('Ungueltiger Scan-Fund.');
        }
        $this->finishAction([$command, $jobid, $index], $message);
    }

    public function monitorAction()
    {
        $this->verifyPost();
        $domain = (string)$this->getRequest()->getPost('domain', '');
        $mode = (string)$this->getRequest()->getPost('mode', '');
        if (!$this->isDomainKnown($domain) || !in_array($mode, ['on', 'off'], true)) {
            throw new pm_Exception('Ungueltige Echtzeit-Ueberwachungseinstellung.');
        }
        $this->finishAction(['monitor-set', $domain, $mode], 'Echtzeit-Ueberwachung aktualisiert.');
    }

    public function alertsAction()
    {
        $this->verifyPost();
        $mode = (string)$this->getRequest()->getPost('mode', '');
        $recipient = trim((string)$this->getRequest()->getPost('recipient', ''));
        if (!in_array($mode, ['on', 'off'], true) || strlen($recipient) > 254 ||
            preg_match('/[\r\n]/', $recipient)) {
            throw new pm_Exception('Ungueltige Benachrichtigungseinstellung.');
        }
        $this->finishAction(['alerts-set', $recipient, $mode], 'E-Mail-Einstellungen aktualisiert.');
    }

    public function alertsTestAction()
    {
        $this->verifyPost();
        $this->finishAction(['alerts-test'], 'Testmail an den lokalen Mail-Transport uebergeben.');
    }

    public function alertsRetryAction()
    {
        $this->verifyPost();
        $this->finishAction(['alerts-retry'], 'Ausstehende E-Mail-Warnungen werden erneut versucht.');
    }

    public function incidentsExportAction()
    {
        // Admin-only GET; export contains only sanitized incident metadata.
        $data = $this->helper(['incidents']);
        $items = isset($data['incidents']) && is_array($data['incidents']) ? $data['incidents'] : [];
        $body = json_encode(['exported_at' => gmdate('c'), 'incidents' => $items],
                            JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE);
        if ($body === false || strlen($body) > 120000) {
            throw new pm_Exception('Export ist zu gross.');
        }
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $response = $this->getResponse();
        $response->setHeader('Content-Type', 'application/json; charset=UTF-8', true);
        $response->setHeader('Content-Disposition', 'attachment; filename="guardian-incidents.json"', true);
        $response->setHeader('Cache-Control', 'no-store', true);
        $response->setBody($body);
    }

    public function fail2banStatusAction()
    {
        if (!$this->getRequest()->isGet()) {
            throw new pm_Exception('GET erforderlich.');
        }
        $jail = (string)$this->getRequest()->getQuery('jail', '');
        if (!preg_match('/^[A-Za-z0-9_.-]{1,80}$/D', $jail)) {
            throw new pm_Exception('Ungueltiger Fail2Ban-Jail.');
        }
        $data = $this->helper(['fail2ban-details', $jail]);
        $body = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($body) || strlen($body) > 40000) {
            throw new RuntimeException('Fail2Ban-Antwort ungueltig oder zu gross.');
        }
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $this->getResponse()->setHeader('Content-Type', 'application/json; charset=UTF-8', true)
            ->setHeader('Cache-Control', 'no-store', true)
            ->setBody($body);
    }

    public function fail2banGlobalStatusAction()
    {
        try {
            if (!$this->getRequest()->isGet()) {
                throw new pm_Exception('GET erforderlich.');
            }
            $this->sendFail2banJson($this->helper(['fail2ban-global-details']));
        } catch (Exception $e) {
            $this->sendFail2banJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function fail2banGlobalSetAction()
    {
        try {
            $this->verifyPost();
            $request = $this->getRequest();
            $values = [];
            foreach (['maxretry', 'findtime', 'bantime'] as $key) {
                $value = $request->getPost($key, '');
                if (!is_string($value) || !preg_match('/^-?\d{1,8}$/D', $value)) {
                    throw new pm_Exception('Ungueltige globale Fail2Ban-Einstellung.');
                }
                $values[$key] = $value;
            }
            $sha256 = $request->getPost('sha256', '');
            if (!is_string($sha256) || !preg_match('/^[a-f0-9]{64}$/D', $sha256)) {
                throw new pm_Exception('Fail2Ban-Konfiguration ist ungueltig oder veraltet.');
            }
            $this->sendFail2banJson($this->helper(['fail2ban-global-set', $values['maxretry'],
                $values['findtime'], $values['bantime'], $sha256]));
        } catch (Exception $e) {
            $this->sendFail2banJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function fail2banGlobalRestoreAction()
    {
        try {
            $this->verifyPost();
            $request = $this->getRequest();
            $backup = $request->getPost('backup_id', '');
            $sha256 = $request->getPost('sha256', '');
            if (!is_string($backup) || !preg_match('/^[a-f0-9]{32}$/D', $backup) ||
                !is_string($sha256) || !preg_match('/^[a-f0-9]{64}$/D', $sha256)) {
                throw new pm_Exception('Fail2Ban-Rollback ist ungueltig oder veraltet.');
            }
            $this->sendFail2banJson($this->helper(['fail2ban-global-restore', $backup, $sha256]));
        } catch (Exception $e) {
            $this->sendFail2banJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    private function sendFail2banJson(array $data, $status = 200)
    {
        $body = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($body) || strlen($body) > 40000) {
            throw new RuntimeException('Fail2Ban-Antwort ungueltig oder zu gross.');
        }
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $response = $this->getResponse();
        if ($status !== 200) {
            $response->setHttpResponseCode($status);
        }
        $response->setHeader('Content-Type', 'application/json; charset=UTF-8', true)
            ->setHeader('Cache-Control', 'no-store', true)
            ->setHeader('X-Content-Type-Options', 'nosniff', true)
            ->setBody($body);
    }

    private function sendDockerJson(array $data, $status = 200)
    {
        $body = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($body) || strlen($body) > 3000000) {
            throw new RuntimeException('Docker-Antwort ungueltig oder zu gross.');
        }
        $this->_helper->viewRenderer->setNoRender();
        $this->_helper->layout->disableLayout();
        $response = $this->getResponse();
        if ($status !== 200) {
            $response->setHttpResponseCode($status);
        }
        $response->setHeader('Content-Type', 'application/json; charset=UTF-8', true)
            ->setHeader('Cache-Control', 'no-store', true)
            ->setHeader('X-Content-Type-Options', 'nosniff', true)
            ->setBody($body);
    }

    public function dockerStatusAction()
    {
        try {
            if (!$this->getRequest()->isGet()) {
                throw new pm_Exception('GET erforderlich.');
            }
            $this->sendDockerJson($this->dockerHelper(['status']));
        } catch (Exception $e) {
            $this->sendDockerJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function dockerFileAction()
    {
        try {
            if (!$this->getRequest()->isGet()) {
                throw new pm_Exception('GET erforderlich.');
            }
            $project = $this->getRequest()->getQuery('project', '');
            $index = $this->getRequest()->getQuery('index', '');
            if (!is_string($project) || !is_string($index)) {
                throw new pm_Exception('Ungueltige Docker-Eingabe.');
            }
            if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/D', $project) ||
                !preg_match('/^\d{1,2}$/D', $index)) {
                throw new pm_Exception('Ungueltiges Docker-Compose-Projekt oder Datei.');
            }
            $this->sendDockerJson($this->dockerHelper(['compose-file', $project, $index]));
        } catch (Exception $e) {
            $this->sendDockerJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function dockerManageAction()
    {
        try {
            $this->verifyPost();
            $post = $this->getRequest();
            $readPost = static function ($key, $default = '', $maximum = 254) use ($post) {
                $value = $post->getPost($key, $default);
                if (!is_string($value) || strlen($value) > $maximum) {
                    throw new pm_Exception('Ungueltige Docker-Eingabe.');
                }
                return $value;
            };
            $operation = $readPost('operation', '', 40);
            $project = $readPost('project');
            $container = $readPost('container', '', 64);
            $args = [];
            $stdin = '';
            if ($operation === 'compose-recover') {
                $backup = $readPost('backup', '', 32);
                if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/D', $project) ||
                    !preg_match('/^[a-f0-9]{32}$/D', $backup)) {
                    throw new pm_Exception('Ungueltiger Compose-Backupverweis.');
                }
                $args = ['compose-recover', $project, $backup];
            } elseif (in_array($operation, ['compose-up', 'compose-stop', 'compose-restart', 'compose-down', 'compose-delete'], true)) {
                if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/D', $project)) {
                    throw new pm_Exception('Ungueltiger Compose-Projektname.');
                }
                $args = [$operation, $project];
            } elseif (in_array($operation, ['container-start', 'container-stop', 'container-restart',
                'container-remove', 'container-logs'], true)) {
                if (!preg_match('/^[a-f0-9]{12,64}$/D', $container)) {
                    throw new pm_Exception('Ungueltige Container-ID.');
                }
                $args = [$operation, $container];
            } elseif ($operation === 'container-update') {
                if (!preg_match('/^[a-f0-9]{12,64}$/D', $container)) {
                    throw new pm_Exception('Ungueltige Container-ID.');
                }
                $memory = $readPost('memory_mib', '', 5);
                $cpus = $readPost('cpus', '', 5);
                $restart = $readPost('restart', '', 20);
                if (($memory !== '' && !preg_match('/^\d{1,5}$/D', $memory)) ||
                    ($cpus !== '' && !preg_match('/^\d{1,2}(?:\.\d{1,2})?$/D', $cpus)) ||
                    ($restart !== '' && !in_array($restart, ['no', 'always', 'unless-stopped', 'on-failure'], true))) {
                    throw new pm_Exception('Ungueltige Container-Einstellungen.');
                }
                $args = ['container-update', $container, $memory === '' ? '-' : $memory,
                    $cpus === '' ? '-' : $cpus, $restart === '' ? '-' : $restart];
            } elseif ($operation === 'container-create') {
                $name = $readPost('name');
                $image = $readPost('image', '', 255);
                $memory = $readPost('memory_mib', '', 5);
                $cpus = $readPost('cpus', '', 5);
                $restart = $readPost('restart', 'unless-stopped', 20);
                $bind = $readPost('bind', '127.0.0.1', 15);
                $hostPort = $readPost('host_port', '', 5);
                $containerPort = $readPost('container_port', '', 5);
                $protocol = $readPost('protocol', 'tcp', 3);
                $volume = $readPost('volume', '', 63);
                $mountPath = $readPost('mount_path', '', 181);
                if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/D', $name) ||
                    !preg_match('/^[A-Za-z0-9][A-Za-z0-9._:\/@+-]{0,254}$/D', $image) ||
                    !preg_match('/^\d{1,5}$/D', $memory) ||
                    !preg_match('/^\d{1,2}(?:\.\d{1,2})?$/D', $cpus) ||
                    !in_array($restart, ['no', 'always', 'unless-stopped', 'on-failure'], true) ||
                    !in_array($bind, ['127.0.0.1', '0.0.0.0'], true) ||
                    ($hostPort !== '' && !preg_match('/^\d{1,5}$/D', $hostPort)) ||
                    ($containerPort !== '' && !preg_match('/^\d{1,5}$/D', $containerPort)) ||
                    !in_array($protocol, ['tcp', 'udp'], true) ||
                    ($volume !== '' && !preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/D', $volume)) ||
                    ($mountPath !== '' && (!preg_match('#^/[A-Za-z0-9._/-]{1,180}$#D', $mountPath) ||
                        strpos($mountPath, '..') !== false || $mountPath === '/'))) {
                    throw new pm_Exception('Ungueltige Angaben zum neuen Container.');
                }
                $args = ['container-create', $name, $image, $memory, $cpus, $restart, $bind,
                    $hostPort === '' ? '-' : $hostPort, $containerPort === '' ? '-' : $containerPort,
                    $protocol, $volume === '' ? '-' : $volume, $mountPath === '' ? '-' : $mountPath];
            } elseif (in_array($operation, ['compose-validate', 'compose-save', 'compose-create', 'compose-restore'], true)) {
                if ($operation === 'compose-create') {
                    $yaml = $readPost('yaml', '', 524288);
                    if ($yaml === '') {
                        throw new pm_Exception('Compose-YAML muss zwischen 1 Byte und 512 KiB gross sein.');
                    }
                    $stdin = $yaml;
                    if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/D', $project)) {
                        throw new pm_Exception('Ungueltiger neuer Compose-Projektname.');
                    }
                    $args = ['compose-create', $project];
                } else {
                    $index = $readPost('index', '', 2);
                    $sha256 = $readPost('sha256', '', 64);
                    if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/D', $project) ||
                        !preg_match('/^\d{1,2}$/D', $index) ||
                        !preg_match('/^[a-f0-9]{64}$/D', $sha256)) {
                        throw new pm_Exception('Ungueltiger Compose-Projektverweis.');
                    }
                    if ($operation === 'compose-restore') {
                        $backup = $readPost('backup', '', 32);
                        if (!preg_match('/^[a-f0-9]{32}$/D', $backup)) {
                            throw new pm_Exception('Ungueltiger Compose-Backupverweis.');
                        }
                        $args = ['compose-restore', $project, $index, $sha256, $backup];
                    } else {
                        $yaml = $readPost('yaml', '', 524288);
                        if ($yaml === '') {
                            throw new pm_Exception('Compose-YAML muss zwischen 1 Byte und 512 KiB gross sein.');
                        }
                        $stdin = $yaml;
                        $args = [$operation, $project, $index, $sha256];
                    }
                }
            } else {
                throw new pm_Exception('Unbekannte Docker-Aktion.');
            }
            $this->sendDockerJson($this->dockerHelper($args, $stdin));
        } catch (Exception $e) {
            $this->sendDockerJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function fail2banSetAction()
    {
        try {
            $this->verifyPost();
            $request = $this->getRequest();
            $jail = (string)$request->getPost('jail', '');
            $sha256 = (string)$request->getPost('sha256', '');
            $values = [];
            foreach (['maxretry', 'findtime', 'bantime'] as $key) {
                $value = $request->getPost($key, '');
                if (!is_string($value) || !preg_match('/^-?\d{1,8}$/D', $value)) {
                    throw new pm_Exception('Ungueltige Fail2Ban-Einstellung.');
                }
                $values[$key] = $value;
            }
            if (!preg_match('/^[A-Za-z0-9_.-]{1,80}$/D', $jail) ||
                !preg_match('/^[a-f0-9]{64}$/D', $sha256)) {
                throw new pm_Exception('Fail2Ban-Konfiguration ist ungueltig oder veraltet.');
            }
            $data = $this->helper(['fail2ban-set', $jail, $values['maxretry'],
                $values['findtime'], $values['bantime'], $sha256]);
            $this->sendFail2banJson($data);
        } catch (Exception $e) {
            $this->sendFail2banJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function fail2banRestoreAction()
    {
        try {
            $this->verifyPost();
            $request = $this->getRequest();
            $jail = (string)$request->getPost('jail', '');
            $backup = (string)$request->getPost('backup_id', '');
            $sha256 = (string)$request->getPost('sha256', '');
            if (!preg_match('/^[A-Za-z0-9_.-]{1,80}$/D', $jail) ||
                !preg_match('/^[a-f0-9]{32}$/D', $backup) ||
                !preg_match('/^[a-f0-9]{64}$/D', $sha256)) {
                throw new pm_Exception('Fail2Ban-Rollback ist ungueltig oder veraltet.');
            }
            $data = $this->helper(['fail2ban-restore', $jail, $backup, $sha256]);
            $this->sendFail2banJson($data);
        } catch (Exception $e) {
            $this->sendFail2banJson(['ok' => false, 'error' => substr($e->getMessage(), 0, 350)], 400);
        }
    }

    public function ipAction()
    {
        $this->verifyPost();
        $jail = (string)$this->getRequest()->getPost('jail', '');
        $ip = (string)$this->getRequest()->getPost('ip', '');
        $operation = (string)$this->getRequest()->getPost('operation', '');
        if (!filter_var($ip, FILTER_VALIDATE_IP) ||
            !in_array($operation, ['ban', 'unban', 'permanent'], true) ||
            ($operation !== 'permanent' && !preg_match('/^[A-Za-z0-9_.-]{1,80}$/', $jail))) {
            throw new pm_Exception('Ungueltige IP-Sperraktion.');
        }
        if ($operation === 'permanent') {
            $remote = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR'])
                ? $_SERVER['REMOTE_ADDR'] : '';
            $this->finishAction(['firewall-action', 'ban', $ip, $remote, '0'],
                'Dauerhafte Plesk-Sperre vorbereitet. Separaten Zugriff testen und danach bestaetigen.');
            return;
        }
        $this->finishAction(['ip-action', $jail, $ip, $operation], 'Fail2Ban-IP-Aktion bearbeitet.');
    }

    public function ipBulkAction()
    {
        $this->verifyPost();
        $items = $this->getRequest()->getPost('items', []);
        if (!is_array($items) || count($items) < 1 || count($items) > 50) {
            throw new pm_Exception('Ungueltige Auswahl: 1 bis 50 Fail2Ban-Sperren.');
        }
        $released = 0;
        $failed = 0;
        foreach ($items as $item) {
            if (!is_string($item) || !preg_match('/^([A-Za-z0-9_.-]{1,80})\|([0-9A-Fa-f:.]{2,45})$/', $item, $match) ||
                !filter_var($match[2], FILTER_VALIDATE_IP)) {
                $failed++;
                continue;
            }
            try {
                $this->helper(['ip-action', $match[1], $match[2], 'unban']);
                $released++;
            } catch (Exception $e) {
                $failed++;
            }
        }
        if ($failed > 0) {
            $this->_status->addMessage('error', $released . ' Fail2Ban-Sperren freigegeben, ' . $failed . ' fehlgeschlagen.');
        } else {
            $this->_status->addMessage('info', $released . ' Fail2Ban-Sperren freigegeben.');
        }
        $this->redirect(pm_Context::getBaseUrl());
    }

    public function firewallAction()
    {
        $this->verifyPost();
        $request = $this->getRequest();
        $operation = (string)$request->getPost('operation', '');
        if (!in_array($operation, ['ban', 'unban', 'port-allow', 'port-deny', 'port-remove', 'rule-edit',
            'debug-on', 'debug-off',
            'allowlist-add', 'allowlist-remove', 'confirm', 'cancel'], true)) {
            throw new pm_Exception('Ungueltige Plesk-Firewall-Aktion.');
        }
        if (in_array($operation, ['debug-on', 'debug-off'], true)) {
            $this->finishAction(['firewall-debug-set', $operation === 'debug-on' ? 'on' : 'off'],
                $operation === 'debug-on' ? 'Guardian-Moduldiagnose aktiviert.' : 'Guardian-Moduldiagnose deaktiviert.');
            return;
        }
        if ($operation === 'allowlist-add') {
            $network = trim((string)$request->getPost('network', ''));
            $comment = trim((string)$request->getPost('comment', ''));
            if ($network === '' || strlen($network) > 80 || $comment === '' || strlen($comment) > 120 ||
                preg_match('/[\x00-\x1F\x7F]/', $comment)) {
                throw new pm_Exception('IP-Netz und Kommentar (1 bis 120 druckbare Zeichen) erforderlich.');
            }
            $this->finishAction(['firewall-action', 'allowlist-add', $network, $comment],
                'Guardian-IP-Ausnahme hinzugefuegt.');
            return;
        }
        if ($operation === 'allowlist-remove') {
            $network = trim((string)$request->getPost('network', ''));
            if ($network === '' || strlen($network) > 80) {
                throw new pm_Exception('IP-Adresse oder CIDR erforderlich.');
            }
            $this->finishAction(['firewall-action', 'allowlist-remove', $network],
                'Guardian-IP-Ausnahme entfernt.');
            return;
        }
        if (in_array($operation, ['ban', 'unban', 'port-allow', 'port-deny'], true)) {
            $network = trim((string)$request->getPost('network', ''));
            if ($network === '' || strlen($network) > 80) {
                throw new pm_Exception('IPv4-/IPv6-Adresse oder CIDR erforderlich.');
            }
            // REMOTE_ADDR is the actual panel connection peer. Do not trust forwarded headers here.
            $remote = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR'])
                ? $_SERVER['REMOTE_ADDR'] : '';
            $arguments = ['firewall-action', $operation, $network, $remote];
            if ($operation === 'ban') {
                $ttl = (string)$request->getPost('ttl', '0');
                if (!in_array($ttl, ['0', '3600', '86400', '604800'], true)) {
                    throw new pm_Exception('Ungueltige Sperrdauer ausgewaehlt.');
                }
                $arguments[] = $ttl;
            } elseif (in_array($operation, ['port-allow', 'port-deny'], true)) {
                $port = (string)$request->getPost('port', '');
                $protocol = (string)$request->getPost('protocol', '');
                $ttl = (string)$request->getPost('ttl', '0');
                if (!preg_match('/^[1-9][0-9]{0,4}$/D', $port) || (int)$port > 65535 ||
                    !in_array($protocol, ['tcp', 'udp'], true) ||
                    !in_array($ttl, ['0', '3600', '86400', '604800'], true)) {
                    throw new pm_Exception('Port, Transportprotokoll oder Regeldauer ungueltig.');
                }
                $arguments[] = $port;
                $arguments[] = $protocol;
                $arguments[] = $ttl;
            }
            $this->finishAction($arguments,
                'Plesk-Firewall-Aenderung wurde gestartet.');
            return;
        }
        if ($operation === 'port-remove') {
            $ruleId = (string)$request->getPost('rule_id', '');
            if (!preg_match('/^[0-9]{1,12}$/D', $ruleId)) {
                throw new pm_Exception('Ungueltige Guardian-Firewall-Regel-ID.');
            }
            $this->finishAction(['firewall-action', 'port-remove', $ruleId],
                'Plesk-Firewall-Portregel wird entfernt.');
            return;
        }
        if ($operation === 'rule-edit') {
            $ruleId = $request->getPost('rule_id', '');
            $fingerprint = $request->getPost('edit_token', '');
            $name = $request->getPost('rule_name', '');
            $action = $request->getPost('rule_action', '');
            $source = $request->getPost('source', '');
            $ports = $request->getPost('ports', '');
            if (!is_string($ruleId) || !is_string($fingerprint) || !is_string($name) ||
                !is_string($action) || !is_string($source) || !is_string($ports)) {
                throw new pm_Exception('Regelaenderung enthaelt ungueltige Felder.');
            }
            $name = trim($name);
            $source = trim($source);
            $ports = trim($ports);
            if (!preg_match('/^[0-9]{1,12}$/D', $ruleId) || !preg_match('/^[a-f0-9]{64}$/D', $fingerprint) ||
                $name === '' || strlen($name) > 120 || preg_match('/[\x00-\x1F\x7F]/', $name) ||
                !in_array($action, ['allow', 'deny'], true) || strlen($source) > 200 || strlen($ports) > 100) {
                throw new pm_Exception('Regelname, Quelle, Portliste oder Regel-ID ist ungueltig.');
            }
            try {
                $this->helper(['firewall-rule-edit', $ruleId, $fingerprint, $name, $action, $source, $ports]);
                $this->_status->addMessage('info', 'Plesk-Regelaenderung gestartet. Verbindung testen und anschliessend bestaetigen.');
            } catch (Exception $e) {
                $this->_status->addMessage('error', $e->getMessage());
            }
            $this->redirect(pm_Context::getBaseUrl() . '#guardian-firewall');
            return;
        }
        if ($operation === 'confirm' && $request->getPost('tested', '') !== '1') {
            throw new pm_Exception('Vor der Bestaetigung zuerst eine getrennte SSH- oder Admin-Verbindung testen.');
        }
        $this->finishAction(['firewall-action', $operation],
            $operation === 'confirm' ? 'Plesk-Firewall-Aenderung bestaetigt.' : 'Plesk-Firewall-Rollback angefordert.');
    }
}
