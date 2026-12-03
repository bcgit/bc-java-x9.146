package org.bouncycastle.pqc.jcajce.spec;

/**
 * @deprecated use {@link org.bouncycastle.jcajce.spec.XMSSParameterSpec} instead.
 */
@Deprecated
public class XMSSParameterSpec
    extends org.bouncycastle.jcajce.spec.XMSSParameterSpec
{
    public static final XMSSParameterSpec SHA2_10_256 = new XMSSParameterSpec(10, SHA256);
    public static final XMSSParameterSpec SHA2_16_256 = new XMSSParameterSpec(16, SHA256);
    public static final XMSSParameterSpec SHA2_20_256 = new XMSSParameterSpec(20, SHA256);
    public static final XMSSParameterSpec SHAKE_10_256 = new XMSSParameterSpec(10, SHAKE128);
    public static final XMSSParameterSpec SHAKE_16_256 = new XMSSParameterSpec(16, SHAKE128);
    public static final XMSSParameterSpec SHAKE_20_256 = new XMSSParameterSpec(20, SHAKE128);
    public static final XMSSParameterSpec SHA2_10_512 = new XMSSParameterSpec(10, SHA512);
    public static final XMSSParameterSpec SHA2_16_512 = new XMSSParameterSpec(16, SHA512);
    public static final XMSSParameterSpec SHA2_20_512 = new XMSSParameterSpec(20, SHA512);
    public static final XMSSParameterSpec SHAKE_10_512 = new XMSSParameterSpec(10, SHAKE256);
    public static final XMSSParameterSpec SHAKE_16_512 = new XMSSParameterSpec(16, SHAKE256);
    public static final XMSSParameterSpec SHAKE_20_512 = new XMSSParameterSpec(20, SHAKE256);
    public static final XMSSParameterSpec SHA2_10_192 = new XMSSParameterSpec(10, SHA256_192);
    public static final XMSSParameterSpec SHA2_16_192 = new XMSSParameterSpec(16, SHA256_192);
    public static final XMSSParameterSpec SHA2_20_192 = new XMSSParameterSpec(20, SHA256_192);
    public static final XMSSParameterSpec SHAKE256_10_256 = new XMSSParameterSpec(10, SHAKE256_256);
    public static final XMSSParameterSpec SHAKE256_16_256 = new XMSSParameterSpec(16, SHAKE256_256);
    public static final XMSSParameterSpec SHAKE256_20_256 = new XMSSParameterSpec(20, SHAKE256_256);
    public static final XMSSParameterSpec SHAKE256_10_192 = new XMSSParameterSpec(10, SHAKE256_192);
    public static final XMSSParameterSpec SHAKE256_16_192 = new XMSSParameterSpec(16, SHAKE256_192);
    public static final XMSSParameterSpec SHAKE256_20_192 = new XMSSParameterSpec(20, SHAKE256_192);

    public XMSSParameterSpec(int height, String treeDigest)
    {
        super(height, treeDigest);
    }
}
