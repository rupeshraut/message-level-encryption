package io.mle.rest.servlet;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/** Request seen by the application: the plaintext body, with Content-Length to match. */
final class DecryptedRequest extends HttpServletRequestWrapper {

    private final byte[] body;

    DecryptedRequest(HttpServletRequest request, byte[] body) {
        super(request);
        this.body = body;
    }

    @Override public int getContentLength() { return body.length; }
    @Override public long getContentLengthLong() { return body.length; }

    @Override
    public String getHeader(String name) {
        if ("Content-Length".equalsIgnoreCase(name)) return String.valueOf(body.length);
        if ("Transfer-Encoding".equalsIgnoreCase(name)) return null;
        return super.getHeader(name);
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
        if ("Content-Length".equalsIgnoreCase(name)) return Collections.enumeration(List.of(getHeader(name)));
        if ("Transfer-Encoding".equalsIgnoreCase(name)) return Collections.emptyEnumeration();
        return super.getHeaders(name);
    }

    @Override
    public Enumeration<String> getHeaderNames() {
        List<String> names = new ArrayList<>(Collections.list(super.getHeaderNames()));
        names.removeIf("Transfer-Encoding"::equalsIgnoreCase);
        if (names.stream().noneMatch("Content-Length"::equalsIgnoreCase)) names.add("Content-Length");
        return Collections.enumeration(names);
    }

    @Override
    public ServletInputStream getInputStream() {
        ByteArrayInputStream in = new ByteArrayInputStream(body);
        return new ServletInputStream() {
            @Override public boolean isFinished() { return in.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener listener) {
                throw new UnsupportedOperationException("async reads are not supported");
            }
            @Override public int read() { return in.read(); }
            @Override public int read(byte[] b, int off, int len) { return in.read(b, off, len); }
        };
    }

    @Override
    public BufferedReader getReader() {
        String enc = getCharacterEncoding();
        Charset cs = enc != null ? Charset.forName(enc) : StandardCharsets.UTF_8;
        return new BufferedReader(new InputStreamReader(getInputStream(), cs));
    }
}
