package br.edu.ufam.fitldap.bft;

import bftsmart.tom.ServiceProxy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Pool of BFT proxies. Each proxy handles one request at a time and only returns a reply once
 * 2f+1 replicas have sent exactly the same bytes; otherwise the request is sent again.
 */
public final class BftClient implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(BftClient.class);

    private final BlockingQueue<Slot> idle;
    private final int size;
    private final int timeoutSeconds;
    private final int attempts;

    /** Counters start at the clock so that they keep increasing after a restart. */
    private static final class Slot {
        final ServiceProxy proxy;
        long counter = System.currentTimeMillis() << 12;

        Slot(ServiceProxy proxy) {
            this.proxy = proxy;
        }
    }

    public BftClient(Path configHome, int principal, int size, int timeoutSeconds, int attempts) {
        this.size = size;
        this.attempts = attempts;
        this.timeoutSeconds = timeoutSeconds;
        this.idle = new ArrayBlockingQueue<>(size);
        for (int i = 0; i < size; i++) {
            int id = principal + i;
            ServiceProxy proxy = new ServiceProxy(id, configHome.toString(), new PrincipalKeyLoader(configHome, id));
            proxy.setInvokeTimeout(timeoutSeconds);
            idle.add(new Slot(proxy));
        }
    }

    /** @return the voted reply, or null if no quorum was reached in any attempt */
    public byte[] invoke(Envelope.Kind kind, long connectionId, long requestId, boolean bound, byte[] ldap,
                         boolean ordered) throws InterruptedException {
        Slot slot = idle.poll(timeoutSeconds, TimeUnit.SECONDS);
        if (slot == null) {
            LOG.warn("All {} BFT proxies are busy", size);
            return null;
        }
        try {
            for (int attempt = 1; attempt <= attempts; attempt++) {
                byte[] request = new Envelope(kind, ++slot.counter, connectionId, requestId, bound, ldap).encode();
                try {
                    byte[] reply = ordered ? slot.proxy.invokeOrdered(request) : slot.proxy.invokeUnordered(request);
                    if (reply != null) {
                        return reply;
                    }
                } catch (RuntimeException e) {
                    LOG.debug("No quorum", e);
                    Thread.sleep(200L * attempt);
                }
                LOG.warn("{}: fewer than 2f+1 identical replies (attempt {}/{})", kind, attempt, attempts);
            }
            return null;
        } finally {
            idle.add(slot);
        }
    }

    @Override
    public void close() {
        for (Slot slot; (slot = idle.poll()) != null; ) {
            slot.proxy.close();
        }
    }
}
