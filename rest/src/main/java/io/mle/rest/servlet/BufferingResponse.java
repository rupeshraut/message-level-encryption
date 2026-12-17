package io.mle.rest.servlet;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.ByteArrayOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;

/** Holds the application's response body in memory so it can be protected before it is sent. */
final class BufferingResponse extends HttpServletResponseWrapper {

    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    private ServletOutputStream stream;
    private PrintWriter writer;

    BufferingResponse(HttpServletResponse response) { super(response); }

    @Override
    public ServletOutputStream getOutputStream() {
        if (writer != null) throw new IllegalStateException("getWriter() already called");
        if (stream == null) {
            stream = new ServletOutputStream() {
                @Override public boolean isReady() { return true; }
                @Override public void setWriteListener(WriteListener l) {
                    throw new UnsupportedOperationException("async writes are not supported");
                }
                @Override public void write(int b) { buffer.write(b); }
                @Override public void write(byte[] b, int off, int len) { buffer.write(b, off, len); }
            };
        }
        return stream;
    }

    @Override
    public PrintWriter getWriter() {
        if (stream != null) throw new IllegalStateException("getOutputStream() already called");
        if (writer == null) {
            writer = new PrintWriter(new OutputStreamWriter(buffer, Charset.forName(getCharacterEncoding())));
        }
        return writer;
    }

    /**
     * The container would render its error page in clear, outside this filter. Keep only the status;
     * the (empty) body then goes through the normal protected path.
     */
    @Override public void sendError(int sc) { resetBuffer(); setStatus(sc); }
    @Override public void sendError(int sc, String msg) { sendError(sc); }

    // Length and flushing apply to the protected body, which the filter writes itself.
    @Override public void setContentLength(int len) { }
    @Override public void setContentLengthLong(long len) { }
    @Override public void flushBuffer() { if (writer != null) writer.flush(); }
    @Override public void resetBuffer() { buffer.reset(); }
    @Override public void reset() { super.reset(); buffer.reset(); }

    byte[] toByteArray() {
        if (writer != null) writer.flush();
        return buffer.toByteArray();
    }
}
