package org.bouncycastle.cert.selector;

import java.math.BigInteger;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Selector;

/**
 * a basic index for a X509CertificateHolder class
 */
public class X509CertificateHolderSelector
    implements Selector
{
    private byte[] subjectKeyId;

    private X500Name issuer;
    private BigInteger serialNumber;

    /**
     * Construct a selector with the value of a public key's subjectKeyId.
     *
     * @param subjectKeyId a subjectKeyId
     */
    public X509CertificateHolderSelector(byte[] subjectKeyId)
    {
        this(null, null, subjectKeyId);
    }

    /**
     * Construct a signer ID based on the issuer and serial number of the signer's associated
     * certificate.
     *
     * @param issuer the issuer of the signer's associated certificate.
     * @param serialNumber the serial number of the signer's associated certificate.
     */
    public X509CertificateHolderSelector(X500Name issuer, BigInteger serialNumber)
    {
        this(issuer, serialNumber, null);
    }

    /**
     * Construct a signer ID based on the issuer and serial number of the signer's associated
     * certificate.
     *
     * @param issuer the issuer of the signer's associated certificate.
     * @param serialNumber the serial number of the signer's associated certificate.
     * @param subjectKeyId the subject key identifier to use to match the signers associated certificate.
     */
    public X509CertificateHolderSelector(X500Name issuer, BigInteger serialNumber, byte[] subjectKeyId)
    {
        this.issuer = issuer;
        this.serialNumber = serialNumber;
        this.subjectKeyId = Arrays.clone(subjectKeyId);
    }

    public X500Name getIssuer()
    {
        return issuer;
    }

    public BigInteger getSerialNumber()
    {
        return serialNumber;
    }

    public byte[] getSubjectKeyIdentifier()
    {
        return Arrays.clone(subjectKeyId);
    }

    public int hashCode()
    {
        int code = Arrays.hashCode(subjectKeyId);

        if (this.serialNumber != null)
        {
            code ^= this.serialNumber.hashCode();
        }

        if (this.issuer != null)
        {
            code ^= this.issuer.hashCode();
        }

        return code;
    }

    public boolean equals(
        Object  o)
    {
        if (!(o instanceof X509CertificateHolderSelector))
        {
            return false;
        }

        X509CertificateHolderSelector id = (X509CertificateHolderSelector)o;

        return Arrays.areEqual(subjectKeyId, id.subjectKeyId)
            && equalsObj(this.serialNumber, id.serialNumber)
            && issuersEqual(this.issuer, id.issuer);
    }

    private static boolean issuersEqual(X500Name a, X500Name b)
    {
        return (a != null) ? (b != null && namesEqual(a, b)) : b == null;
    }

    private boolean equalsObj(Object a, Object b)
    {
        return (a != null) ? a.equals(b) : b == null;
    }

    public boolean match(Object obj)
    {
        if (obj instanceof X509CertificateHolder)
        {
            X509CertificateHolder certHldr = (X509CertificateHolder)obj;

            if (this.getSerialNumber() != null)
            {
                IssuerAndSerialNumber iAndS = new IssuerAndSerialNumber(certHldr.toASN1Structure());

                // the serial first: it is a cheap reject, the name comparison is not
                return iAndS.getSerialNumber().hasValue(this.serialNumber)
                    && this.issuer != null && namesEqual(iAndS.getName(), this.issuer);
            }
            else if (subjectKeyId != null)
            {
                Extension ext = certHldr.getExtension(Extension.subjectKeyIdentifier);

                if (ext == null)
                {
                    return Arrays.areEqual(subjectKeyId, MSOutlookKeyIdCalculator.calculateKeyId(certHldr.getSubjectPublicKeyInfo()));
                }

                byte[] subKeyID = ASN1OctetString.getInstance(ext.getParsedValue()).getOctets();

                return Arrays.areEqual(subjectKeyId, subKeyID);
            }
        }
        else if (obj instanceof byte[])
        {
            return Arrays.areEqual(subjectKeyId, (byte[])obj);
        }

        return false;
    }

    /**
     * Compare two issuer names the way the default X500Name style does, without the quadratic
     * pairwise RDN search that X500Name.equals falls back to (in bcprov) whenever the encodings
     * differ. Identical encodings are equal; otherwise the RDNs are compared position by position,
     * in order or, when the first attribute types differ, in reverse; only when that fails are
     * the two multisets of RDNs compared, by sorting the canonical form of every RDN once, so a
     * name taken from an untrusted message costs n log n in its number of RDNs rather than n^2.
     */
    static boolean namesEqual(X500Name name1, X500Name name2)
    {
        if (name1 == name2)
        {
            return true;
        }

        if (name1.size() != name2.size())
        {
            return false;
        }

        if (name1.toASN1Primitive().equals(name2.toASN1Primitive()))
        {
            return true;
        }

        RDN[] rdns1 = name1.getRDNs();
        RDN[] rdns2 = name2.getRDNs();
        int count = rdns1.length;

        if (count == 0)
        {
            return true;
        }

        boolean reverse = false;

        if (rdns1[0].getFirst() != null && rdns2[0].getFirst() != null)
        {
            reverse = !rdns1[0].getFirst().getType().equals(rdns2[0].getFirst().getType());  // guess forward
        }

        boolean positional = true;
        for (int i = 0; i != count && positional; i++)
        {
            positional = IETFUtils.rDNAreEqual(rdns1[i], rdns2[reverse ? count - 1 - i : i]);
        }

        if (positional)
        {
            return true;
        }

        // the same RDNs in some other order: sort each side's canonical forms and compare in step
        RDNKey[] keys1 = canonicalKeys(rdns1);
        RDNKey[] keys2 = canonicalKeys(rdns2);

        java.util.Arrays.sort(keys1);
        java.util.Arrays.sort(keys2);

        for (int i = 0; i != count; i++)
        {
            if (keys1[i].compareTo(keys2[i]) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static RDNKey[] canonicalKeys(RDN[] rdns)
    {
        RDNKey[] keys = new RDNKey[rdns.length];

        for (int i = 0; i != rdns.length; i++)
        {
            keys[i] = new RDNKey(rdns[i]);
        }

        return keys;
    }

    /**
     * The canonical form of one RDN: its attribute types and canonical values in order, the
     * relation IETFUtils.rDNAreEqual applies, held as separate strings so no delimiter can be
     * confused with value content.
     */
    private static final class RDNKey
        implements Comparable
    {
        private final String[] types;
        private final String[] values;

        RDNKey(RDN rdn)
        {
            AttributeTypeAndValue[] atvs = rdn.getTypesAndValues();

            types = new String[atvs.length];
            values = new String[atvs.length];

            for (int i = 0; i != atvs.length; i++)
            {
                types[i] = atvs[i].getType().getId();
                values[i] = IETFUtils.canonicalString(atvs[i].getValue());
            }
        }

        public int compareTo(Object o)
        {
            RDNKey other = (RDNKey)o;

            if (types.length != other.types.length)
            {
                return types.length < other.types.length ? -1 : 1;
            }

            for (int i = 0; i != types.length; i++)
            {
                int cmp = types[i].compareTo(other.types[i]);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = values[i].compareTo(other.values[i]);
                if (cmp != 0)
                {
                    return cmp;
                }
            }

            return 0;
        }
    }

    public Object clone()
    {
        return new X509CertificateHolderSelector(this.issuer, this.serialNumber, this.subjectKeyId);
    }
}
