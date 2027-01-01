package br.edu.ufam.fitldap.replica;

import java.util.Set;
import java.util.TreeSet;

/**
 * Who may do what. Enforced by the replicas, not by the LDAP servers, whose access control languages
 * are all different.
 *
 * @param adminGroup      members of this group may write anything
 * @param anonymousRead   whether unauthenticated clients may search
 * @param selfWritable    attributes that users may change in their own entry
 */
public record AccessPolicy(String adminGroup, boolean anonymousRead, Set<String> selfWritable) {

    public static AccessPolicy of(String adminGroup, boolean anonymousRead, Iterable<String> selfWritable) {
        Set<String> names = new TreeSet<>();
        selfWritable.forEach(name -> names.add(Canonical.attributeName(name)));
        return new AccessPolicy(adminGroup, anonymousRead, names);
    }
}
