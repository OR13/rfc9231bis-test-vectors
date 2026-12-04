<?php
require $argv[2].'/vendor/autoload.php';
require $argv[3].'/vendor/autoload.php';
require $argv[3].'/tests/XML/CustomSignable.php';
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use SimpleSAML\XMLSecurity\XML\ds\Signature;
use SimpleSAML\XMLSecurity\Key\PublicKey;
use SimpleSAML\XMLSecurity\CryptoEncoding\PEM;
use SimpleSAML\XMLSecurity\Alg\Signature\SignatureAlgorithmFactory;
use SimpleSAML\XMLSchema\Type\IDValue;
// Only maps our synthetic Envelope to the library's documented element API.
// Canonicalization, reference validation and signature verification stay native.
class ExchangeEnvelope extends SimpleSAML\XMLSecurity\Test\XML\CustomSignable {
    public const string NS='';
    public static function fromXML(Dom\Element $xml): static {
        if($xml->localName!=='Envelope')throw new Exception('Unexpected root');
        $object=new static($xml,IDValue::fromString($xml->getAttribute('ID')));
        $signatures=Signature::getChildrenOfClass($xml);
        if(count($signatures)>1)throw new Exception('Expected at most one signature');
        if($signatures)$object->signature=$signatures[0];return $object;
    }
}
$dir=$argv[1];$results=[];
function verifyNative($stack,$dir,$id,$tampered=false){
    $pem=file_get_contents("$dir/$id.pem");$file="$dir/$id".($tampered?'-tampered':'').'.xml';
    $doc=new DOMDocument();$doc->load($file,LIBXML_NONET);
    $uri=$doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS,'SignatureMethod')->item(0)->getAttribute('Algorithm');
    if($stack==='xmlseclibs'){
        $key=new XMLSecurityKey($uri,['type'=>'public']);$key->loadKey($pem);
        $sig=new XMLSecurityDSig();$sig->idKeys=['ID'];$nodes=$sig->verifyDocument($key,$doc);
        if(count($nodes)!==1)throw new Exception('Unexpected references');
        return;
    }
    $doc=Dom\XMLDocument::createFromFile($file,LIBXML_NONET);
    $key=new PublicKey(PEM::fromString($pem));
    $verifier=(new SignatureAlgorithmFactory())->getAlgorithm($uri,$key);
    $verified=ExchangeEnvelope::fromXML($doc->documentElement)->verify($verifier);
    if($verified->getXML()->getElementsByTagName('Payload')->item(0)->textContent!=='PUBLIC interop fixture')throw new Exception('wrong verified content');
}
foreach(['xmlseclibs','simplesamlphp'] as $stack){
    $control=false;
    foreach(['rsa-control','ml-dsa-65-empty'] as $id){
        $row=['library'=>$stack,'id'=>$id,'operation'=>'verify','actual_pq_key'=>str_starts_with($id,'ml-dsa')];
        try{verifyNative($stack,$dir,$id);}
        catch(Throwable $e){$row+=['result'=>'rejected','diagnostic'=>get_class($e).': '.$e->getMessage()];$results[]=$row;continue;}
        $rejected=false;try{verifyNative($stack,$dir,$id,true);}catch(Throwable $e){$rejected=true;}
        if(!$rejected)throw new Exception('tampering accepted');
        $row+=['result'=>'verified','tampered_rejected'=>true];$results[]=$row;
        if($id==='rsa-control')$control=true;
    }
    if(!$control)throw new Exception('classical control failed: '.json_encode($results));
}
echo json_encode(['results'=>$results],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
