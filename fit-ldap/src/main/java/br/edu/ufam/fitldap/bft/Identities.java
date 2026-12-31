package br.edu.ufam.fitldap.bft;

import bftsmart.communication.TlsIdentity;

/** Allocation of BFT-SMaRt process ids. Each principal has one key pair and a block of 1000 ids. */
public final class Identities {

    private static final int GATEWAY_BASE = 1_000;
    private static final int AUDITOR_BASE = 100_000;

    private Identities() {
    }

    /** Gateways are numbered from 1. */
    public static int gateway(int number) {
        return GATEWAY_BASE * number;
    }

    /** The BFT client that each replica uses to audit itself against the others. */
    public static int auditor(int replicaId) {
        return AUDITOR_BASE + 1_000 * replicaId;
    }

    public static int principal(int processId) {
        return TlsIdentity.principal(processId);
    }

    public static boolean isGateway(int processId) {
        return processId >= GATEWAY_BASE && processId < AUDITOR_BASE;
    }

    public static boolean isAuditor(int processId) {
        return processId >= AUDITOR_BASE;
    }
}
