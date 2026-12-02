<?php

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function dolibarrAppRespond($status, $payload)
{
	http_response_code($status);
	echo json_encode($payload);
	exit;
}

$secretPath = '/run/dolibarr_app_secret/internal-secret';
$expectedSecret = is_readable($secretPath) ? trim(file_get_contents($secretPath)) : '';
$providedSecret = $_SERVER['HTTP_X_DOLIBARR_APP_SECRET'] ?? '';
if ($expectedSecret === '' || !hash_equals($expectedSecret, $providedSecret)) {
	dolibarrAppRespond(403, array('message' => 'Accès interne refusé.'));
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
	dolibarrAppRespond(405, array('message' => 'Méthode HTTP non autorisée.'));
}

$credentials = json_decode(file_get_contents('php://input'), true);
if (!is_array($credentials)) {
	dolibarrAppRespond(400, array('message' => 'Requête JSON invalide.'));
}
$appLogin = trim((string) ($credentials['login'] ?? ''));
$appPassword = (string) ($credentials['password'] ?? '');
if ($appLogin === '' || $appPassword === '' || strlen($appLogin) > 255 || strlen($appPassword) > 4096) {
	dolibarrAppRespond(400, array('message' => 'Identifiant ou mot de passe invalide.'));
}

define('NOCSRFCHECK', 1);
define('NOTOKENRENEWAL', 1);
define('NOLOGIN', 1);
define('NOREQUIREMENU', 1);
define('NOREQUIREHTML', 1);
define('NOREQUIREAJAX', 1);
define('NOSESSION', 1);

require __DIR__ . '/../../main.inc.php';

global $conf, $db;
require_once DOL_DOCUMENT_ROOT . '/core/login/functions_dolibarr.php';

$entity = (int) ($conf->entity ?: 1);
$authenticatedLogin = check_user_password_dolibarr($appLogin, $appPassword, $entity);
if (empty($authenticatedLogin) || $authenticatedLogin === '--bad-login-validity--') {
	dolibarrAppRespond(401, array('message' => 'Identifiant ou mot de passe incorrect.'));
}

$account = new User($db);
if ($account->fetch(0, $authenticatedLogin, '', 0, $entity) <= 0) {
	dolibarrAppRespond(401, array('message' => 'Identifiant ou mot de passe incorrect.'));
}
if (empty($account->api_key)) {
	dolibarrAppRespond(403, array(
		'message' => 'L’accès API n’est pas configuré pour ce compte. Contactez l’administrateur Dolibarr.',
	));
}

dolibarrAppRespond(200, array(
	'login' => $account->login,
	'apiKey' => $account->api_key,
));
