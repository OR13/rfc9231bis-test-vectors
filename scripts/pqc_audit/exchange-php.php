<?php
require $argv[2].'/vendor/autoload.php';
require $argv[3].'/vendor/autoload.php';
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use SimpleSAML\XMLSecurity\Alg\KeyTransport\KeyTransportAlgorithmFactory;
use SimpleSAML\XMLSecurity\Alg\Encryption\EncryptionAlgorithmFactory;
use SimpleSAML\XMLSecurity\CryptoEncoding\PEM;
use SimpleSAML\XMLSecurity\Key\PrivateKey;
use SimpleSAML\XMLSecurity\Key\SymmetricKey;
use SimpleSAML\XMLSecurity\XML\xenc\EncryptedKey;
use SimpleSAML\XMLSecurity\XML\xenc\EncryptedData;
$dir=$argv[1];$rows=json_decode(file_get_contents("$dir/encryption-manifest.json"),true,flags:JSON_THROW_ON_ERROR);
function consume($stack,$dir,$row,$file,$keyFile){
    $xml=file_get_contents("$dir/$file");$pem=file_get_contents("$dir/$keyFile");
    $x='http://www.w3.org/2001/04/xmlenc#';
    if($stack==='xmlseclibs'){
        $doc=new DOMDocument();$doc->loadXML($xml,LIBXML_NONET);
        $ek=$doc->getElementsByTagNameNS($x,'EncryptedKey')->item(0);
        $method=$ek->getElementsByTagNameNS($x,'EncryptionMethod')->item(0)->getAttribute('Algorithm');
        $key=new XMLSecurityKey($method,['type'=>'private']);$key->loadKey($pem);
        $enc=new XMLSecEnc();$enc->setNode($ek);$cek=$enc->decryptNode($key,false);
        $root=$doc->documentElement;$method=$root->getElementsByTagNameNS($x,'EncryptionMethod')->item(0)->getAttribute('Algorithm');
        $key=new XMLSecurityKey($method);$key->loadKey($cek);
        $enc=new XMLSecEnc();$enc->setNode($root);return $enc->decryptNode($key,false);
    }
    $doc=Dom\XMLDocument::createFromString($xml,LIBXML_NONET);
    $data=EncryptedData::fromXML($doc->documentElement);
    $ek=EncryptedKey::fromXML($doc->getElementsByTagNameNS($x,'EncryptedKey')->item(0));
    $private=new PrivateKey(PEM::fromString($pem));
    $decryptor=(new KeyTransportAlgorithmFactory())->getAlgorithm($ek->getEncryptionMethod()->getAlgorithm()->getValue(),$private);
    $cek=$ek->decrypt($decryptor);
    $decryptor=(new EncryptionAlgorithmFactory())->getAlgorithm($data->getEncryptionMethod()->getAlgorithm()->getValue(),new SymmetricKey($cek));
    return $decryptor->decrypt(base64_decode($data->getCipherData()->getCipherValue()->getContent()->getValue(),true));
}
$results=[];
foreach(['xmlseclibs','simplesamlphp'] as $stack){
    $control=false;
    foreach($rows as $row){
        $result=['library'=>$stack,'id'=>$row['id'],'operation'=>'decrypt','actual_pq_key'=>str_starts_with($row['id'],'ml-kem')];
        try{$plaintext=consume($stack,$dir,$row,$row['file'],$row['key']);}
        catch(Throwable $e){$result['result']='rejected';$result['diagnostic']=get_class($e).': '.$e->getMessage();$results[]=$result;continue;}
        if($plaintext!==$row['plaintext'])throw new Exception('wrong plaintext');
        $negative=[[$row['file'],$row['wrong_key']]];if(isset($row['tampered']))$negative[]=[$row['tampered'],$row['key']];
        foreach($negative as [$file,$key]){
            $rejected=false;try{consume($stack,$dir,$row,$file,$key);}catch(Throwable $e){$rejected=true;}
            if(!$rejected)throw new Exception('accepted negative');
        }
        $result+=['result'=>'decrypted','wrong_key_rejected'=>true,'tampered_rejected'=>isset($row['tampered'])];$results[]=$result;
        if($row['id']==='rsa-gcm')$control=true;
    }
    if(!$control)throw new Exception('classical control failed: '.$stack.' '.json_encode($results));
}
echo json_encode(['results'=>$results],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
