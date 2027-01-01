package br.edu.ufam.fitldap.replica;

import com.unboundid.asn1.ASN1OctetString;
import com.unboundid.ldap.matchingrules.MatchingRule;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldap.sdk.schema.AttributeTypeDefinition;
import com.unboundid.ldap.sdk.schema.EntryValidator;
import com.unboundid.ldap.sdk.schema.ObjectClassDefinition;
import com.unboundid.ldap.sdk.schema.Schema;
import com.unboundid.ldif.LDIFReader;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Makes the output of different LDAP implementations comparable byte by byte. Servers disagree on
 * attribute order and case, on DN formatting, on implicit object classes and on operational
 * attributes; without a canonical form, 2f+1 identical replies would be impossible with diversity.
 */
public final class Canonical {

    public static final String PASSWORD = "userPassword";

    private static final String DN_SYNTAX = "1.3.6.1.4.1.1466.115.121.1.12";
    /** Directory string, IA5 string and printable string. */
    private static final Set<String> TEXT_SYNTAXES = Set.of("1.3.6.1.4.1.1466.115.121.1.15",
            "1.3.6.1.4.1.1466.115.121.1.26", "1.3.6.1.4.1.1466.115.121.1.44");
    private static final Schema SCHEMA = loadSchema();

    /** Object classes available, with the same meaning, in every supported server. */
    private static final Set<String> OBJECT_CLASSES = lowercase(List.of("top", "domain", "dcObject", "country",
            "locality", "organization", "organizationalUnit", "organizationalRole", "person",
            "organizationalPerson", "inetOrgPerson", "groupOfNames", "groupOfUniqueNames", "posixAccount",
            "shadowAccount"));

    private Canonical() {
    }

    private static Schema loadSchema() {
        try (InputStream in = Canonical.class.getResourceAsStream("/fit-schema.ldif")) {
            try (LDIFReader reader = new LDIFReader(in)) {
                return Schema.mergeSchemas(Schema.getDefaultStandardSchema(), new Schema(reader.readEntry()));
            }
        } catch (Exception e) {
            throw new IllegalStateException("Invalid built-in schema", e);
        }
    }

    public static Schema schema() {
        return SCHEMA;
    }

    /** Lower case, no optional spaces, multi-valued RDNs sorted, only mandatory characters escaped. */
    public static String dn(String dn) throws LDAPException {
        List<RDN> rdns = new ArrayList<>();
        for (RDN rdn : new DN(dn, SCHEMA).getRDNs()) {
            rdns.add(rdn(rdn));
        }
        return new DN(rdns).toMinimallyEncodedString();
    }

    private static RDN rdn(RDN rdn) throws LDAPException {
        TreeMap<String, ASN1OctetString> parts = new TreeMap<>();
        String[] names = rdn.getAttributeNames();
        byte[][] values = rdn.getByteArrayAttributeValues();
        for (int i = 0; i < names.length; i++) {
            MatchingRule rule = MatchingRule.selectEqualityMatchingRule(names[i], SCHEMA);
            parts.put(attributeName(names[i]).toLowerCase(Locale.ROOT), rule.normalize(new ASN1OctetString(values[i])));
        }
        return new RDN(parts.keySet().toArray(new String[0]),
                parts.values().stream().map(ASN1OctetString::getValue).toArray(byte[][]::new), SCHEMA);
    }

    /** Preferred name of the attribute: "surname" and "SN" both become "sn". */
    public static String attributeName(String name) {
        int options = name.indexOf(';');
        String base = options < 0 ? name : name.substring(0, options);
        AttributeTypeDefinition type = SCHEMA.getAttributeType(base);
        String canonical = type == null ? base.toLowerCase(Locale.ROOT) : type.getNameOrOID();
        return options < 0 ? canonical : canonical + name.substring(options).toLowerCase(Locale.ROOT);
    }

    /** User attributes only, sorted by name, with sorted values. */
    public static Entry entry(String canonicalDn, Collection<Attribute> attributes) throws LDAPException {
        TreeMap<String, Attribute> sorted = new TreeMap<>();
        for (Attribute attribute : attributes) {
            String name = attributeName(attribute.getName());
            AttributeTypeDefinition type = SCHEMA.getAttributeType(Attribute.getBaseName(name));
            if (type == null || type.isOperational() || !attribute.hasValue()) {
                continue;
            }
            sorted.merge(name, attribute(name, type, attribute), Attribute::mergeAttributes);
        }
        List<Attribute> result = new ArrayList<>();
        for (Attribute attribute : sorted.values()) {
            result.add(sortValues(attribute));
        }
        return new Entry(canonicalDn, SCHEMA, result);
    }

    private static Attribute attribute(String name, AttributeTypeDefinition type, Attribute source)
            throws LDAPException {
        if (name.equals("objectClass")) {
            return new Attribute(name, SCHEMA, withSuperiors(source.getValues()));
        }
        if (DN_SYNTAX.equals(type.getBaseSyntaxOID(SCHEMA))) {
            List<String> values = new ArrayList<>();
            for (String value : source.getValues()) {
                values.add(DN.isValidDN(value) ? dn(value) : value);
            }
            return new Attribute(name, SCHEMA, values);
        }
        ASN1OctetString[] values = source.getRawValues().clone();
        for (int i = 0; i < values.length; i++) {
            values[i] = new ASN1OctetString(text(name, values[i].getValue(), true));
        }
        return new Attribute(name, MatchingRule.selectEqualityMatchingRule(name, SCHEMA), values);
    }

    /**
     * Collapses repeated spaces, which LDAP string matching ignores (RFC 4518, 2.6.1): OpenDJ does not
     * ignore them when the value has characters outside ASCII.
     */
    public static byte[] text(String name, byte[] value, boolean trim) {
        AttributeTypeDefinition type = SCHEMA.getAttributeType(Attribute.getBaseName(name));
        if (type == null || !TEXT_SYNTAXES.contains(String.valueOf(type.getBaseSyntaxOID(SCHEMA)))) {
            return value;
        }
        // byte by byte, since the value may not be valid UTF-8
        String latin = new String(value, StandardCharsets.ISO_8859_1).replaceAll(" {2,}", " ");
        if (trim && latin.length() > 1) {
            latin = latin.substring(latin.charAt(0) == ' ' ? 1 : 0,
                    latin.length() - (latin.charAt(latin.length() - 1) == ' ' ? 1 : 0));
        }
        return latin.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static Attribute sortValues(Attribute attribute) {
        ASN1OctetString[] values = attribute.getRawValues().clone();
        java.util.Arrays.sort(values, Comparator.comparing(ASN1OctetString::getValue, java.util.Arrays::compareUnsigned));
        return new Attribute(attribute.getName(), MatchingRule.selectEqualityMatchingRule(attribute.getName(), SCHEMA),
                values);
    }

    private static Collection<String> withSuperiors(String[] names) {
        TreeSet<String> result = new TreeSet<>();
        for (String name : names) {
            ObjectClassDefinition definition = SCHEMA.getObjectClass(name);
            if (definition == null) {
                result.add(name);
                continue;
            }
            result.add(definition.getNameOrOID());
            for (ObjectClassDefinition superior : definition.getSuperiorClasses(SCHEMA, true)) {
                result.add(superior.getNameOrOID());
            }
        }
        return result;
    }

    /**
     * Schema check applied before touching any server, so that all replicas accept or reject a write
     * together no matter how strict their own LDAP server is.
     *
     * @return the reason why the entry is invalid, or null
     */
    public static String violation(Entry entry) {
        for (Attribute attribute : entry.getAttributes()) {
            if (attribute.hasOptions()) {
                return "attribute options are not supported: " + attribute.getName();
            }
            for (byte[] value : attribute.getValueByteArrays()) {
                if (value.length == 0) {
                    return "empty value in " + attribute.getName();
                }
                if (attribute.getName().equals("jpegPhoto") && !isJpeg(value)) {
                    return "jpegPhoto does not contain a JPEG image";
                }
            }
        }
        for (String name : entry.getObjectClassValues() == null ? new String[0] : entry.getObjectClassValues()) {
            if (!OBJECT_CLASSES.contains(name.toLowerCase(Locale.ROOT))) {
                return "unsupported objectClass: " + name;
            }
        }
        List<String> reasons = new ArrayList<>();
        if (new EntryValidator(SCHEMA).entryIsValid(entry, reasons)) {
            return null;
        }
        reasons.sort(null);
        return String.join("; ", reasons);
    }

    /** ApacheDS is the only server that looks inside the image. */
    private static boolean isJpeg(byte[] value) {
        if (value.length < 11 || (value[0] & 0xff) != 0xff || (value[1] & 0xff) != 0xd8) {
            return false;
        }
        String format = new String(value, 6, 4, StandardCharsets.US_ASCII);
        int marker = (value[2] & 0xff) << 8 | value[3] & 0xff;
        return marker == 0xffe0 && format.equals("JFIF") || marker == 0xffe1 && format.equals("Exif");
    }

    /** Attributes the client sent but the schema does not know, or that only servers may write. */
    public static String unwritable(Collection<String> names) {
        for (String name : new TreeSet<>(names)) {
            AttributeTypeDefinition type = SCHEMA.getAttributeType(Attribute.getBaseName(name));
            if (type == null) {
                return "unknown attribute: " + name;
            }
            if (type.isOperational() || type.isNoUserModification()) {
                return "operational attribute: " + name;
            }
        }
        return null;
    }

    private static Set<String> lowercase(List<String> names) {
        Set<String> result = new TreeSet<>();
        names.forEach(name -> result.add(name.toLowerCase(Locale.ROOT)));
        return result;
    }
}
