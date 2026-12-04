#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <openssl/pem.h>
#include <xercesc/util/PlatformUtils.hpp>
#include <xercesc/util/XMLString.hpp>
#include <xercesc/parsers/XercesDOMParser.hpp>
#include <xsec/utils/XSECPlatformUtils.hpp>
#include <xsec/utils/XSECBinTXFMInputStream.hpp>
#include <xsec/framework/XSECProvider.hpp>
#include <xsec/framework/XSECException.hpp>
#include <xsec/enc/XSECCryptoException.hpp>
#include <xsec/enc/OpenSSL/OpenSSLCryptoProvider.hpp>
#include <xsec/enc/OpenSSL/OpenSSLCryptoKeyRSA.hpp>
#include <xsec/xenc/XENCCipher.hpp>
using namespace xercesc;
int main(int argc,char** argv){
    if(argc!=3)return 2;
    XMLPlatformUtils::Initialize();XSECPlatformUtils::Initialise();int result=1;
    try{
        std::ifstream input(argv[2]);std::string pem((std::istreambuf_iterator<char>(input)),{});
        BIO* bio=BIO_new_mem_buf(pem.data(),pem.size());EVP_PKEY* pk=PEM_read_bio_PrivateKey(bio,nullptr,nullptr,nullptr);BIO_free(bio);
        if(!pk)throw std::runtime_error("OpenSSL private key import failed");
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> owned(pk,EVP_PKEY_free);
        unsigned char* der=nullptr;int length=i2d_PUBKEY(pk,&der);
        if(length<=0)throw std::runtime_error("public key export failed");
        OpenSSLCryptoProvider crypto;
        std::unique_ptr<XSECCryptoKey> supported(crypto.keyDER((const char*)der,length,false));OPENSSL_free(der);
        if(!supported)throw std::runtime_error("XML-Security-C keyDER returned null for actual recipient key type "+std::string(EVP_PKEY_get0_type_name(pk)));
        if(EVP_PKEY_id(pk)!=EVP_PKEY_RSA)throw std::runtime_error("private-key adapter not implemented for this native key type");
        XercesDOMParser parser;parser.setDoNamespaces(true);parser.setLoadExternalDTD(false);parser.parse(argv[1]);
        XSECProvider provider;auto* cipher=provider.newCipher(parser.getDocument());cipher->setKEK(new OpenSSLCryptoKeyRSA(pk));
        std::unique_ptr<XSECBinTXFMInputStream> stream(cipher->decryptToBinInputStream(parser.getDocument()->getDocumentElement()));
        XMLByte buffer[4096];XMLSize_t count;while((count=stream->readBytes(buffer,sizeof buffer))!=0)std::cout.write((char*)buffer,count);
        stream.reset();provider.releaseCipher(cipher);result=0;
    }catch(const XSECException& e){char* msg=XMLString::transcode(e.getMsg());std::cerr<<msg;XMLString::release(&msg);}
    catch(const XSECCryptoException& e){std::cerr<<e.getMsg();}
    catch(const std::exception& e){std::cerr<<e.what();}
    XSECPlatformUtils::Terminate();XMLPlatformUtils::Terminate();return result;
}
