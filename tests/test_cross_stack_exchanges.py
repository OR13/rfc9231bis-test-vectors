"""Opt-in live exchanges with actual PQ keys, not RSA dispatch substitutes.

PQC_EXCHANGE_RUN=1 enables the suite. Missing tools/builds then FAIL setup;
only specific, observed native capability rejections become expected failures.
"""
import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from Crypto.PublicKey import MLDSA
from lxml import etree
import pytest

from scripts.pqc_audit.exchanges import generate
from xmlsec_vectors.common import ROOT, DS, b64, un64

pytestmark=[pytest.mark.external_xml,pytest.mark.skipif(os.environ.get('PQC_EXCHANGE_RUN')!='1',reason='Opt in with PQC_EXCHANGE_RUN=1 and provision pinned runtimes')]
NATIVE_ML_DSA = [f'ml-dsa-{level}-{context}' for level in (44,65,87)
                 for context in ('empty', b'xmlsec'.hex())]
TARGETS=['node','go','xmlseclibs','simplesamlphp','dotnet','shibboleth','python-xmlsec','signxml','libxmlsec','santuario','xml-sec','bergshamra']
ENCRYPTORS=[t for t in TARGETS if t!='signxml']  # SignXML has no XML Encryption API.


@pytest.fixture(scope='module')
def live_matrix(tmp_path_factory):
    work=tmp_path_factory.mktemp('cross-stack-exchanges');fixtures=work/'fixtures';generate(fixtures)
    base=Path(os.environ.get('PQC_AUDIT_HOME',ROOT/'.interop/pqc-audit')).resolve()
    script=ROOT/'scripts/pqc_audit';report={};env=os.environ.copy()
    report['fixture_sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in fixtures.iterdir() if p.is_file()}
    env['PYTHONPATH']=str(ROOT)
    env['NODE_PATH']=str(base/'node/node_modules')
    env['DYLD_LIBRARY_PATH']=str(base/'xml-security-c-3.0.0/xsec/.libs')
    env['DOTNET_CLI_TELEMETRY_OPTOUT']='1'
    def command(argv,cwd=ROOT):
        p=subprocess.run(list(map(str,argv)),cwd=cwd,env=env,capture_output=True,text=True,timeout=240)
        assert p.returncode==0, f'{argv}\nexit={p.returncode}\n{p.stdout[-6000:]}\n{p.stderr[-6000:]}'
        return p.stdout
    def capture(name,argv,cwd=ROOT):
        text=command(argv,cwd);report[name]=json.loads(text[text.index('{'):]);return report[name]
    def runpy(name,file,*args):return capture(name,[sys.executable,script/file,*args])
    capture('node-signatures',['node',script/'node.cjs',fixtures])
    capture('node-encryption',['node',script/'exchange-node.cjs',fixtures])
    capture('go-signatures',['go','run','-mod=readonly',script/'exchange-signatures.go',fixtures],base/'go')
    capture('go-encryption',['go','run','-mod=readonly',script/'exchange-go.go',fixtures],base/'go')
    capture('php-signatures',['php',script/'exchange-signatures.php',fixtures,base/'xmlseclibs',base/'php-xml-security'])
    capture('php-encryption',['php',script/'exchange-php.php',fixtures,base/'xmlseclibs',base/'php-xml-security'])
    shutil.copytree(script/'dotnet-exchanges',work/'dotnet')
    capture('dotnet',[os.environ.get('PQC_DOTNET',str(base/'dotnet10/dotnet')),'run','--project',work/'dotnet','--',fixtures])
    runpy('shibboleth-signatures','shibboleth.py',base/'shibboleth-check',fixtures,'--actual-keys')
    runpy('shibboleth-encryption','exchange-native.py','shibboleth',base/'shibboleth-decrypt',fixtures)
    capture('python-signatures',['uv','run','--with','signxml==5.4.0','python','-m','scripts.pqc_audit.python',fixtures])
    actual=runpy('python-actual-signatures','exchange-python-signatures.py',fixtures)
    report['python-signatures']['results']=[r for r in report['python-signatures']['results'] if r['library']!='python-xmlsec']+actual['results']
    runpy('python-encryption','exchange-python.py',fixtures)
    kem=os.environ['PQC_LIBXMLSEC_KEM']
    runpy('libxmlsec-encryption','exchange-native.py','libxmlsec',kem,fixtures)
    native=Path(os.environ.get('PQC_LIBXMLSEC_SIGNATURE',ROOT/'.interop/build-openssl/apps/xmlsec1'))
    rust=Path(os.environ.get('PQC_RUST_XML',ROOT/'.interop/xml-sec/target/release/xmlsec1'))
    berg=Path(os.environ.get('PQC_BERGSHAMRA',ROOT/'.interop/bergshamra/target/release/bergshamra'))
    for name,binary in [('libxmlsec',native),('xml-sec',rust),('bergshamra',berg)]:
        if name!='libxmlsec':runpy(name+'-encryption','exchange-native.py',name,binary,fixtures)
        rows=[]
        for case in ['rsa-control', *NATIVE_ML_DSA]:
            root=etree.parse(str(fixtures/(case+'.xml'))).getroot();sig=root.find('{'+DS+'}Signature')
            info=etree.SubElement(sig,'{'+DS+'}KeyInfo');etree.SubElement(info,'{'+DS+'}KeyName').text='fixture-key'
            file=work/(case+'.xml');file.write_bytes(etree.tostring(root))
            cmd=[binary,'--verify','--pubkey-pem:fixture-key',fixtures/(case+'.pem'),'--id-attr:ID','Envelope']
            if name=='libxmlsec':cmd+=['--enabled-reference-uris','same-doc']
            if name=='bergshamra':cmd=[binary,'verify','--key-name','fixture-key:'+str(fixtures/(case+'.pem')),'--trusted-keys-only']
            cmd.append(file)
            if name=='bergshamra' and case.endswith(b'xmlsec'.hex()):
                probe=subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=30)
                if probe.returncode:
                    assert probe.returncode==1 and 'INVALID: signature value verification failed' in probe.stderr, probe
                    rows.append(dict(id=case,result='context-rejected',diagnostic=probe.stderr.strip()))
                    continue
            else:
                command(cmd)
            if case in NATIVE_ML_DSA:
                public=MLDSA.import_key((fixtures/(case+'.pem')).read_bytes())
                wrong=MLDSA.generate(param_set=public.param_set).public_key()
                wrong_path=work/'wrong-ml-dsa.pem'
                wrong_path.write_text(wrong.export_key(format='PEM'))
                wrong_cmd=[str(arg).replace(str(fixtures/(case+'.pem')),str(wrong_path)) for arg in cmd]
                assert str(wrong_path) in ' '.join(wrong_cmd)
                negative=subprocess.run(wrong_cmd,capture_output=True,text=True,env=env,timeout=30)
                assert negative.returncode>0,(name,case,'wrong key accepted or process crashed')
            value=sig.find('{'+DS+'}SignatureValue')
            raw=un64(value.text)
            for node,changed in [(root.find('Payload'),'tampered'),
                                 (value,b64(bytes([raw[0]^1])+raw[1:]))]:
                original=node.text
                node.text=changed
                file.write_bytes(etree.tostring(root))
                node.text=original
                negative=subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=30)
                assert negative.returncode>0,(name,case,node.tag,'tampering accepted or process crashed')
            rows.append(dict(id=case,result='verified',tampered_rejected=True,signature_tampering_rejected=True,
                             wrong_key_rejected=case in NATIVE_ML_DSA))
        report[name+'-signatures']={'results':rows}
    from xmlsec_vectors.xwing import read_ciphertext, decapsulate
    bc=Path(os.environ.get('PQC_BCPROV',Path.home()/'.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar'))
    jdk=Path(os.environ['JAVA_HOME'])/'bin'
    command([jdk/'javac','-cp',bc,'-d',work,script/'XWingInterop.java'])
    report['xwing']={'bcprov_sha256':hashlib.sha256(bc.read_bytes()).hexdigest(),'results':[]}
    for v in json.loads((ROOT/'vectors/xwing.json').read_text())['vectors']:
        ct=read_ciphertext((ROOT/'vectors'/v['file']).read_bytes())
        output=command([jdk/'java','-cp',os.pathsep.join(map(str,(bc,work))),'XWingInterop',
                        v['seed_hex'],v['public_key_hex'],ct.hex()])
        ss,fresh,expected=output.splitlines()
        assert ss==v['shared_secret_hex']
        assert decapsulate(bytes.fromhex(v['seed_hex']),bytes.fromhex(fresh)).hex()==expected
        report['xwing']['results'].append(dict(id=v['id'],known_answer=True,java_to_python=True))
    maven=os.environ.get('PQC_MAVEN','mvn')
    for folder,commit in [('xmlseclibs','67e191c1484a58dbc780fadacdb70f05e90ebac2'),('php-xml-security','fad3f9f3f8f3d75fc70eb3a7d09545009a36240d')]:
        assert command(['git','rev-parse','HEAD'],base/folder).strip()==commit
        command(['git','diff','--exit-code','HEAD','--','src'],base/folder)
    pin=json.loads((ROOT/'references/pqc-audit/santuario.json').read_text())
    java=kem_java=base/'santuario-main'
    assert command(['git','rev-parse','HEAD'],java).strip()==pin['commit']
    command(['git','diff','--exit-code','HEAD','--','src/main'],java)
    report['santuario-provenance']=pin
    shutil.copyfile(script/'PqcInteropTest.java',java/'src/test/java/org/apache/xml/security/test/dom/signature/PqcInteropTest.java')
    command(['uv','run','--with','signxml==5.4.0','python','-m','scripts.pqc_audit.signxml_java','prepare',work/'java'])
    command([maven,'-B','-f',java/'pom.xml','-P','bouncycastle','-Dtest=PqcInteropTest',f'-Dinterop.dir={work / "java"}','test'])
    capture('santuario-signatures',['uv','run','--with','signxml==5.4.0','python','-m','scripts.pqc_audit.signxml_java','verify',work/'java'])
    shutil.copyfile(script/'ExchangeEncryptionTest.java',kem_java/'src/test/java/org/apache/xml/security/test/dom/encryption/ExchangeEncryptionTest.java')
    command([maven,'-B','-f',kem_java/'pom.xml','-P','bouncycastle','-Dtest=ExchangeEncryptionTest',f'-Dexchange.dir={fixtures}','test'])
    for source,name in [(java,'PqcInteropTest'),(kem_java,'ExchangeEncryptionTest')]:
        files=list((source/'target/surefire-reports').glob('TEST-*.'+name+'.xml'));assert len(files)==1
        suite=etree.parse(str(files[0])).getroot()
        assert suite.get('tests')=='1' and all(suite.get(k)=='0' for k in ('errors','failures','skipped')),suite.attrib
    rows=[]
    for line in (fixtures/'santuario-encryption.tsv').read_text().splitlines()[1:]:
        case,result,diagnostic=line.split('\t',2);rows.append(dict(id=case,result=result,diagnostic=diagnostic))
    report['santuario-encryption']={'results':rows}
    # Fresh producer/consumer checks in both directions, not just corpus reads.
    command([sys.executable,'-m','scripts.check_libxmlsec_mlkem',kem,work/'native-kem-roundtrip'])
    report['libxmlsec-roundtrip']={'bidirectional':True,'wrong_key_and_ciphertext_negatives':True}
    env['MAVEN']=maven;env['SANTUARIO_SOURCE']=str(kem_java)
    command([ROOT/'scripts/santuario/run.sh',work/'santuario-roundtrip'])
    reports=work/'santuario-roundtrip/santuario/target/surefire-reports'
    for name,tests in [('SantuarioInteropFixtureTest','1'),('PythonReverseInteropTest','5')]:
        files=list(reports.glob('TEST-*.'+name+'.xml'));assert len(files)==1
        suite=etree.parse(str(files[0])).getroot()
        assert suite.get('tests')==tests and all(suite.get(k)=='0' for k in ('errors','failures','skipped')),suite.attrib
    report['santuario-roundtrip']={'bidirectional':True,'wrong_key_and_ciphertext_negatives':True}
    capture('native-kem-pair',[sys.executable,'-m','scripts.pqc_audit.native_kem_pair',kem,rust,work/'native-kem-pair'])
    command([sys.executable,'-m','scripts.pqc_audit.kem_parameters','prepare',work/'kem-parameters'])
    shutil.copyfile(script/'KemParametersTest.java',java/'src/test/java/org/apache/xml/security/test/dom/encryption/KemParametersTest.java')
    command([maven,'-B','-f',java/'pom.xml','-P','bouncycastle','-Dtest=KemParametersTest',f'-Dkem.parameters.dir={work / "kem-parameters"}','test'])
    junit=list((java/'target/surefire-reports').glob('TEST-*.KemParametersTest.xml'));assert len(junit)==1
    suite=etree.parse(str(junit[0])).getroot()
    assert suite.get('tests')=='3' and all(suite.get(k)=='0' for k in ('errors','failures','skipped')),suite.attrib
    capture('santuario-kem-parameters',[sys.executable,'-m','scripts.pqc_audit.kem_parameters','verify',work/'kem-parameters'])

    from datetime import datetime, timezone
    import Crypto, cryptography
    report['execution']={
        'completed_at':datetime.now(timezone.utc).isoformat(),
        'pycryptodome':Crypto.__version__, 'cryptography':cryptography.__version__,
        'santuario':pin,
        'native_binary_sha256':{name:hashlib.sha256(Path(binary).read_bytes()).hexdigest()
            for name,binary in [('libxmlsec-kem',kem),('libxmlsec-signatures',native),('xml-sec',rust),('bergshamra',berg)]},
    }
    dest=Path(os.environ.get('PQC_EXCHANGE_REPORT',str(base/'live-exchanges.json')))
    dest.write_text(json.dumps(report,indent=2)+'\n')
    return report


def result(report,target,operation,case):
    if target=='dotnet':key='dotnet'
    elif target in ('xmlseclibs','simplesamlphp'):key='php-'+operation
    elif target in ('signxml','python-xmlsec'):key='python-'+operation
    else:key=target+'-'+operation
    rows=report[key]['results']
    if target in ('xmlseclibs','simplesamlphp','signxml') or (target=='python-xmlsec' and operation=='signatures'):
        rows=[r for r in rows if r.get('library')==target]
    matches=[r for r in rows if r['id']==case and (target!='dotnet' or r['operation']==('verify' if operation=='signatures' else 'decrypt'))]
    assert len(matches)==1,(target,operation,case,rows)
    return matches[0]


@pytest.mark.parametrize('target',TARGETS)
def test_classical_signature_control(live_matrix,target):
    case='control-rsa-sha256' if target=='santuario' else 'rsa-control'
    assert result(live_matrix,target,'signatures',case)['result'] in ('verified','bidirectional')


@pytest.mark.parametrize('target',TARGETS)
def test_actual_ml_dsa_signature(live_matrix,target):
    row=result(live_matrix,target,'signatures','ml-dsa-65-empty')
    if row['result'] in ('verified','bidirectional'):return
    known={
        'node':r'signature algorithm .* not supported', 'go':r'Unknown signature method:',
        'xmlseclibs':r'Invalid Key Type','simplesamlphp':r'Unknown or unsupported algorithm:',
        'dotnet':r'ArgumentNullException:.*key','shibboleth':r'no verification key loaded',
        'python-xmlsec':r'cannot (read|load) key',
    }
    assert target in known and re.search(known[target],row.get('diagnostic','')),row
    pytest.xfail(f'{target}: {row["diagnostic"]}')


@pytest.mark.parametrize('target',ENCRYPTORS)
def test_classical_encryption_control(live_matrix,target):
    case='rsa-cbc' if target=='dotnet' else 'rsa-gcm'
    assert result(live_matrix,target,'encryption',case)['result']=='decrypted'


@pytest.mark.parametrize('target',ENCRYPTORS)
@pytest.mark.parametrize('case',['ml-kem-direct','ml-kem-ghc'])
def test_actual_ml_kem_ciphertext(live_matrix,target,case):
    row=result(live_matrix,target,'encryption',case)
    if row['result']=='decrypted':return
    known={
        'node':r'(not supported|not secure)', 'go':r'algorithm is not implemented:',
        'xmlseclibs':r'Invalid Key Type','simplesamlphp':r'Unknown or unsupported algorithm:',
        'dotnet':r'PlatformNotSupportedException:', 'shibboleth':r'keyDER returned null.*ML-KEM',
        'python-xmlsec':r'cannot (read|load) key',
        'libxmlsec':r'href=http://www.w3.org/2010/xmlsec-ghc#generic-hybrid', 'santuario':r'unwrap data must be at least 16 bytes',
        'xml-sec':r'(unknown KeyName|unsupported private key)', 'bergshamra':r'unable to auto-detect key format',
    }
    assert row['result']=='rejected' and re.search(known[target],row.get('diagnostic','')),row
    pytest.xfail(f'{target}/{case}: {row["diagnostic"]}')


@pytest.mark.parametrize('target',['libxmlsec','santuario'])
def test_fresh_bidirectional_encryption(live_matrix,target):
    assert live_matrix[target+'-roundtrip']=={'bidirectional':True,'wrong_key_and_ciphertext_negatives':True}


@pytest.mark.parametrize('parameter',[512,768,1024])
@pytest.mark.parametrize('producer,consumer',[
    ('libxmlsec','rust'),('rust','libxmlsec'),('python','libxmlsec'),('python','rust')])
def test_native_pq_encryption_pair(live_matrix,parameter,producer,consumer):
    rows=live_matrix['native-kem-pair']['results']
    matches=[r for r in rows if r['id']==f'ml-kem-{parameter}-{producer}-to-{consumer}']
    assert len(matches)==1
    row=matches[0]
    assert row['result']=='decrypted' and row['independent_python_decryption']
    assert row['negative_checks']==['wrong-key','encapsulation','truncated','extended','gcm-tag']


@pytest.mark.parametrize('parameter',[512,768,1024])
def test_santuario_ghc_parameters(live_matrix,parameter):
    rows=[r for r in live_matrix['santuario-kem-parameters']['results'] if r['parameter']==parameter]
    assert len(rows)==1 and rows[0]['result']=='bidirectional'
    assert rows[0]['negative_checks']==['wrong-key','encapsulation','wrapped-key','gcm-tag']


@pytest.mark.parametrize('target',['libxmlsec','xml-sec','bergshamra'])
@pytest.mark.parametrize('case',[case for case in NATIVE_ML_DSA if case!='ml-dsa-65-empty'])
def test_native_ml_dsa_parameters(live_matrix,target,case):
    row=result(live_matrix,target,'signatures',case)
    if row['result']=='context-rejected':
        assert target=='bergshamra' and case.endswith(b'xmlsec'.hex())
        pytest.xfail(row['diagnostic'])
    assert row['result']=='verified' and row['tampered_rejected'] and row['signature_tampering_rejected'] and row['wrong_key_rejected']


@pytest.mark.parametrize('case',['x-wing-1','x-wing-2','x-wing-3'])
def test_xwing_bouncy_castle(live_matrix,case):
    rows=[r for r in live_matrix['xwing']['results'] if r['id']==case]
    assert len(rows)==1 and rows[0]['known_answer'] and rows[0]['java_to_python']
