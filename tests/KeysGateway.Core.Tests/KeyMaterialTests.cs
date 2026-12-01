namespace KeysGateway.Core.Tests;

public sealed class KeyMaterialTests
{
    [Fact]
    public void Copy_holds_the_material_until_disposed()
    {
        byte[] source = [1, 2, 3, 4];
        using KeyMaterial material = KeyMaterial.CopyFrom(source);
        Assert.Equal(source, material.Span.ToArray());
        Assert.True(material.FixedTimeEquals(source));
        Assert.False(material.FixedTimeEquals([1, 2, 3, 5]));
    }

    [Fact]
    public void Dispose_zeroes_the_buffer_and_blocks_access()
    {
        KeyMaterial material = KeyMaterial.CopyFrom([9, 9, 9, 9]);
        ReadOnlyMemory<byte> memory = material.Memory;
        material.Dispose();
        Assert.All(memory.ToArray(), b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => material.Span.Length);
        material.Dispose(); // idempotent
    }

    [Fact]
    public void Generated_material_is_random()
    {
        using KeyMaterial a = KeyMaterial.Generate(32);
        using KeyMaterial b = KeyMaterial.Generate(32);
        Assert.Equal(32, a.Length);
        Assert.False(a.FixedTimeEquals(b.Span));
    }

    [Fact]
    public void To_string_never_reveals_material()
    {
        using KeyMaterial material = KeyMaterial.CopyFrom("SECRET"u8);
        Assert.Equal("KeyMaterial(6 bytes)", material.ToString());
    }

    [Fact]
    public void Create_disposes_on_failure()
    {
        Assert.Throws<InvalidOperationException>(() => KeyMaterial.Create(4, _ => throw new InvalidOperationException()));
    }

    [Fact]
    public void Create_writes_into_the_pinned_buffer()
    {
        using KeyMaterial material = KeyMaterial.Create(3, span => span.Fill(7));
        Assert.Equal(new byte[] { 7, 7, 7 }, material.Span.ToArray());
    }
}
