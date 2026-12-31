package br.edu.ufam.fitldap.bft;

import com.unboundid.asn1.ASN1Element;
import com.unboundid.asn1.ASN1Exception;
import com.unboundid.asn1.ASN1Sequence;
import com.unboundid.ldap.protocol.LDAPMessage;
import com.unboundid.ldap.protocol.ProtocolOp;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;

import java.util.ArrayList;
import java.util.List;

/** BER encoding of LDAP messages. A reply is a sequence of them: entries followed by the result. */
public final class Messages {

    private Messages() {
    }

    public static byte[] encode(LDAPMessage message) {
        return message.encode().encode();
    }

    public static LDAPMessage decode(byte[] ber) throws LDAPException {
        try {
            return LDAPMessage.decode(ASN1Element.decode(ber));
        } catch (ASN1Exception | RuntimeException e) {
            throw new LDAPException(ResultCode.DECODING_ERROR, e);
        }
    }

    public static byte[] encode(int messageId, List<ProtocolOp> replies) {
        List<ASN1Element> elements = new ArrayList<>(replies.size());
        for (ProtocolOp reply : replies) {
            elements.add(new LDAPMessage(messageId, reply).encode());
        }
        return new ASN1Sequence(elements).encode();
    }

    /** @return at least one message */
    public static List<LDAPMessage> decodeAll(byte[] reply) throws LDAPException {
        try {
            List<LDAPMessage> messages = new ArrayList<>();
            for (ASN1Element element : ASN1Sequence.decodeAsSequence(reply).elements()) {
                messages.add(LDAPMessage.decode(element));
            }
            if (messages.isEmpty()) {
                throw new LDAPException(ResultCode.DECODING_ERROR, "Empty reply");
            }
            return messages;
        } catch (ASN1Exception | RuntimeException e) {
            throw new LDAPException(ResultCode.DECODING_ERROR, e);
        }
    }
}
