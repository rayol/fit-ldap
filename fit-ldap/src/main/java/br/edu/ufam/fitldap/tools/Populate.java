package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/** Fills the directory with numbered people, user000001 onwards, and removes them. The paper uses 45000. */
public final class Populate {

    static final int MAX_ENTRIES = 99_000; // a search returns at most 100000 entries
    private static final int THREADS = 16;
    /** People deleted by hand leave gaps; this many in a row, for each thread, means that there are no more. */
    private static final int MAX_GAP = 20;
    private static final String[] FIRST = {"Ana", "Bruno", "Carla", "Daniel", "Elisa", "Felipe", "Gabriela", "Hugo",
            "Iara", "João", "Karina", "Lucas", "Marina", "Nelson", "Olívia", "Paulo"};
    private static final String[] LAST = {"Almeida", "Barbosa", "Cardoso", "Dias", "Esteves", "Ferreira", "Gomes",
            "Henriques", "Lima", "Martins", "Nogueira", "Oliveira", "Pereira", "Ribeiro", "Souza", "Teixeira"};

    private interface Step {
        /** @return false to end this thread */
        boolean run(LDAPConnection connection, int number) throws LDAPException;
    }

    private Populate() {
    }

    public static void run(Config config, String[] arguments) throws Exception {
        LoadClient client = new LoadClient(config);
        if (arguments.length == 2 && arguments[0].equals("add")) {
            add(client, Integer.parseInt(arguments[1]));
        } else if (arguments.length == 1 && arguments[0].equals("clear")) {
            clear(client);
        } else {
            throw new IllegalArgumentException("Usage: populate add N | populate clear");
        }
    }

    static void add(LoadClient client, int entries) throws Exception {
        if (entries < 0 || entries > MAX_ENTRIES) {
            throw new IllegalArgumentException("The number of entries must be between 0 and " + MAX_ENTRIES);
        }
        AtomicInteger created = new AtomicInteger();
        AtomicInteger done = new AtomicInteger();
        inParallel(client, (connection, number) -> {
            if (number > entries) {
                return false;
            }
            if (LoadClient.addIfMissing(connection, person(number, client.base))) {
                created.incrementAndGet();
            }
            report(done.incrementAndGet(), entries, "created");
            return true;
        });
        System.err.println("populate: " + created + " people created, " + (entries - created.get()) + " already there");
    }

    private static void clear(LoadClient client) throws Exception {
        AtomicInteger deleted = new AtomicInteger();
        ThreadLocal<Integer> gap = ThreadLocal.withInitial(() -> 0);
        inParallel(client, (connection, number) -> {
            if (LoadClient.deleteIfPresent(connection, dn(number, client.base))) {
                gap.set(0);
                report(deleted.incrementAndGet(), 0, "deleted");
            } else {
                gap.set(gap.get() + 1);
            }
            return gap.get() < MAX_GAP;
        });
        System.err.println("populate: " + deleted + " people deleted");
    }

    private static void report(int done, int total, String verb) {
        if (done % 500 == 0) {
            System.err.println("populate: " + done + (total > 0 ? "/" + total : "") + " " + verb);
        }
    }

    private static String dn(int number, String base) {
        return String.format(Locale.ROOT, "uid=user%06d,ou=people,%s", number, base);
    }

    static Entry person(int number, String base) {
        String uid = String.format(Locale.ROOT, "user%06d", number);
        String first = FIRST[number % FIRST.length];
        String last = LAST[number / FIRST.length % LAST.length];
        return new Entry(dn(number, base), new Attribute("objectClass", "inetOrgPerson"), new Attribute("uid", uid),
                new Attribute("cn", first + " " + last), new Attribute("sn", last), new Attribute("givenName", first),
                new Attribute("mail", uid + "@example.org"),
                new Attribute("telephoneNumber", String.format(Locale.ROOT, "+55 92 9%07d", number)));
    }

    private static void inParallel(LoadClient client, Step step) throws Exception {
        try (ExecutorService pool = Executors.newFixedThreadPool(THREADS)) {
            List<Future<?>> running = new ArrayList<>();
            for (int t = 1; t <= THREADS; t++) {
                int first = t;
                running.add(pool.submit(() -> {
                    try (LDAPConnection connection = client.connect()) {
                        int number = first;
                        while (!Thread.currentThread().isInterrupted() && step.run(connection, number)) {
                            number += THREADS;
                        }
                    }
                    return null;
                }));
            }
            try {
                for (Future<?> future : running) {
                    future.get();
                }
            } catch (ExecutionException e) {
                pool.shutdownNow();
                throw e;
            }
        }
    }
}
