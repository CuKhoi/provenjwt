<?php
// Reads each token with firebase/php-jwt, HS256. Prints each claim as '<gettype> <var_export>'.
require '/app/vendor/autoload.php';
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

$key = new Key('provenjwt semantic pilot key 001', 'HS256');
function show($v) {
    if (is_string($v)) {
        $j = json_encode($v, JSON_UNESCAPED_SLASHES);
        return 'string ' . ($j === false ? 'bytes:' . bin2hex($v) : $j);
    }
    return gettype($v) . ' ' . var_export($v, true);
}
$res = [];
foreach (json_decode(file_get_contents('/s/tokens.json'), true) as $name => $t) {
    try {
        $c = (array) JWT::decode($t, $key);
        $res[$name] = [];
        foreach (['role', 'uid', 'exp'] as $k) {
            $res[$name][$k] = array_key_exists($k, $c) ? show($c[$k]) : '-';
        }
    } catch (Throwable $e) {
        $res[$name] = 'reject: ' . get_class($e) . ' ' . $e->getMessage();
    }
}
echo json_encode($res, JSON_UNESCAPED_SLASHES), "\n";
