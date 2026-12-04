// Thin fixture verifier: unmodified XML-Security-C algorithm implementation.
// Explicitly set a resolver because 3.0.0's stock checksig dereferences a null
// default resolver. Same-document references are handled inside the library.
#include <iostream>
#include <stdexcept>
#include <xercesc/util/PlatformUtils.hpp>
#include <xercesc/util/XMLString.hpp>
#include <xercesc/parsers/XercesDOMParser.hpp>
#include <xsec/utils/XSECPlatformUtils.hpp>
#include <xsec/framework/XSECProvider.hpp>
#include <xsec/framework/XSECURIResolver.hpp>
#include <xsec/framework/XSECException.hpp>
#include <xsec/dsig/DSIGSignature.hpp>
#include <xsec/enc/XSECKeyInfoResolverDefault.hpp>
using namespace xercesc;
class NoExternal final : public XSECURIResolver {
public:
    BinInputStream* resolveURI(const XMLCh*) override { throw std::runtime_error("external reference forbidden"); }
    void setBaseURI(const XMLCh*) override {}
    XSECURIResolver* clone() override { return new NoExternal(); }
};
int main(int argc, char** argv) {
    if(argc<2)return 2;
    XMLPlatformUtils::Initialize();XSECPlatformUtils::Initialise();
    int result=1;
    try {
        XercesDOMParser parser;parser.setDoNamespaces(true);parser.setLoadExternalDTD(false);
        parser.parse(argv[argc-1]);
        XSECProvider provider;NoExternal resolver;provider.setDefaultURIResolver(&resolver);
        auto* sig=provider.newSignatureFromDOM(parser.getDocument());
        XSECKeyInfoResolverDefault keys;sig->setKeyInfoResolver(&keys);
        XMLCh* id=XMLString::transcode("ID");sig->setIdByAttributeName(true);sig->registerIdAttributeName(id);XMLString::release(&id);
        sig->load();result=sig->verify()?0:1;
        if(result)std::cerr<<"signature or reference failed\n";
        provider.releaseSignature(sig);
    } catch(const XSECException& e) {
        char* text=XMLString::transcode(e.getMsg());std::cerr<<text<<"\n";XMLString::release(&text);
    } catch(const std::exception& e) {std::cerr<<e.what()<<"\n";}
    XSECPlatformUtils::Terminate();XMLPlatformUtils::Terminate();return result;
}
