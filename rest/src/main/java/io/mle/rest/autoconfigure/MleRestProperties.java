package io.mle.rest.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/** {@code mle.rest.*} properties. */
@ConfigurationProperties(prefix = "mle.rest")
public class MleRestProperties {

    /** Turns REST message level encryption on or off. Off means no filter and no interceptor bean. */
    private boolean enabled = true;

    /** JSON field of the request and response body that holds the encrypted payload. */
    private String envelopeField = "encData";

    private final Server server = new Server();
    private final Client client = new Client();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getEnvelopeField() { return envelopeField; }
    public void setEnvelopeField(String envelopeField) { this.envelopeField = envelopeField; }
    public Server getServer() { return server; }
    public Client getClient() { return client; }

    public static class Server {
        /** Registers the servlet filter. */
        private boolean enabled = true;
        /** URL patterns the filter is mapped to. */
        private List<String> urlPatterns = new ArrayList<>(List.of("/*"));
        /** Paths the filter skips. Exact, or prefix when ending with /**. */
        private List<String> excludedPaths = new ArrayList<>(List.of("/actuator/**"));
        /** Protects responses to protected requests and to requests sending X-MLE-Accept: jose. */
        private boolean encryptResponses = true;
        /** Filter order. */
        private int order = -100;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public List<String> getUrlPatterns() { return urlPatterns; }
        public void setUrlPatterns(List<String> urlPatterns) { this.urlPatterns = urlPatterns; }
        public List<String> getExcludedPaths() { return excludedPaths; }
        public void setExcludedPaths(List<String> excludedPaths) { this.excludedPaths = excludedPaths; }
        public boolean isEncryptResponses() { return encryptResponses; }
        public void setEncryptResponses(boolean encryptResponses) { this.encryptResponses = encryptResponses; }
        public int getOrder() { return order; }
        public void setOrder(int order) { this.order = order; }
    }

    public static class Client {
        /** Creates the MleClientHttpRequestInterceptor bean. It is not added to clients automatically. */
        private boolean enabled = true;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
    }
}
