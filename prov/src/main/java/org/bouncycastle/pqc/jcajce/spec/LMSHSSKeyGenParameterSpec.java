package org.bouncycastle.pqc.jcajce.spec;

/**
 * ParameterSpec for keys using the LMS Hierarchical Signature System (HSS).
 *
 * @deprecated use {@link org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec} instead.
 */
@Deprecated
public class LMSHSSKeyGenParameterSpec
    extends org.bouncycastle.jcajce.spec.LMSHSSKeyGenParameterSpec
{
    private final LMSKeyGenParameterSpec[] specs;

    /**
     * Base constructor, specify the LMS parameters at each level of the hierarchy.
     *
     * @param specs the LMS parameter specs for each level of the hierarchy.
     */
    public LMSHSSKeyGenParameterSpec(LMSKeyGenParameterSpec... specs)
    {
        super(specs);

        this.specs = specs.clone();
    }

    /**
     * Return the LMS parameters for the HSS hierarchy.
     *
     * @return the HSS component LMS parameter specs.
     */
    public LMSKeyGenParameterSpec[] getLMSSpecs()
    {
        return specs.clone();
    }
}
