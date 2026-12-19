import org.apache.xml.security.algorithms.JCEMapper;

class UriRegistry {
    public static void main(String[] args) {
        JCEMapper.registerDefaultAlgorithms();
        for (String uri : args) {
            if (JCEMapper.getAlgorithmClassFromURI(uri) != null) {
                System.out.println(uri);
            }
        }
    }
}
