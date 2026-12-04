<?php
// Two independent audits: xmlseclibs full XML verification and SimpleSAMLphp
// algorithm factory + canonical SignedInfo primitive verification (not full XML).
require $argv[2] . '/vendor/autoload.php';
require $argv[3] . '/vendor/autoload.php';
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use SimpleSAML\XMLSecurity\Alg\Signature\SignatureAlgorithmFactory;
use SimpleSAML\XMLSecurity\Alg\KeyTransport\KeyTransportAlgorithmFactory;
use SimpleSAML\XMLSecurity\Key\PublicKey;
use SimpleSAML\XMLSecurity\CryptoEncoding\PEM;
use SimpleSAML\XMLSecurity\Exception\UnsupportedAlgorithmException;

$dir = $argv[1];
$rows = json_decode(file_get_contents("$dir/manifest.json"), true, flags: JSON_THROW_ON_ERROR);
function xmlVerify($dir, $id, $uri) {
    $doc = new DOMDocument(); $doc->load("$dir/$id.xml", LIBXML_NONET);
    $key = new XMLSecurityKey($uri, ['type'=>'public']);
    $key->loadKey(file_get_contents("$dir/" . str_replace('-tampered','',$id) . '.pem'));
    $sig = new XMLSecurityDSig(); $sig->idKeys = ['ID'];
    return count($sig->verifyDocument($key, $doc)) > 0;
}
$rsa = $rows[0]['uri'];
if (!xmlVerify($dir, 'rsa-control', $rsa)) throw new Exception('classical XML control failed');
$rejected = false;
try { xmlVerify($dir, 'rsa-control-tampered', $rsa); } catch (Throwable $e) { $rejected = true; }
if (!$rejected) throw new Exception('accepted tampered payload');
$xmlRows=[];
foreach ($rows as $row) {
    try { $row['result']=xmlVerify($dir,$row['id'],$row['uri']) ? 'verified' : 'verification-failed'; }
    catch (Throwable $e) { $row['diagnostic']=$e->getMessage(); $row['result']=str_contains($e->getMessage(),'Invalid Key Type') ? 'unsupported' : 'error'; }
    $xmlRows[]=$row;
}
$public = new PublicKey(PEM::fromString(file_get_contents("$dir/control-public.pem")));
$factory = new SignatureAlgorithmFactory();
$verifier = $factory->getAlgorithm($rsa, $public);
$doc = new DOMDocument(); $doc->load("$dir/rsa-control.xml", LIBXML_NONET);
$si = $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS,'SignedInfo')->item(0)->C14N(true,false);
$value=base64_decode($doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS,'SignatureValue')->item(0)->textContent,true);
if (!$verifier->verify($si,$value) || $verifier->verify($si.'tampered',$value)) throw new Exception('SimpleSAMLphp primitive control failed');
$factoryRows=[];
foreach ($rows as $row) {
    try { $factory->getAlgorithm($row['uri'],$public); $row['result']='registered'; }
    catch (UnsupportedAlgorithmException $e) { $row['result']='unsupported'; $row['diagnostic']=$e->getMessage(); }
    $factoryRows[]=$row;
}
$transport=new KeyTransportAlgorithmFactory();
// RSA-OAEP factory construction is a dispatch control, not an encryption roundtrip.
$transport->getAlgorithm('http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',$public);
$kemRows=[];
foreach (['ml-kem-512','ml-kem-768','ml-kem-1024'] as $name) {
    $uri='http://www.w3.org/2026/08/xmldsig-more#'.$name;
    try { $transport->getAlgorithm($uri,$public); $kemRows[]=['uri'=>$uri,'result'=>'registered']; }
    catch (UnsupportedAlgorithmException $e) { $kemRows[]=['uri'=>$uri,'result'=>'unsupported','diagnostic'=>$e->getMessage()]; }
}
echo json_encode(['php'=>PHP_VERSION,'openssl'=>OPENSSL_VERSION_TEXT,
    'xmlseclibs'=>['scope'=>'full XML reference and signature verification','classical_tampering_rejected'=>true,'results'=>$xmlRows],
    'simplesamlphp'=>['scope'=>'stock algorithm factories with RSA key; classical SignedInfo primitive verified; not full XML verification',
    'signature_results'=>$factoryRows,'key_transport_results'=>$kemRows]],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
