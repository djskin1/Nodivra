using System.Security.Cryptography;
using OtpNet;
using QRCoder;

namespace Nodivra.Web.Security;

public static class NodivraTotp
{
    public static string GenerateSecret()
    {
        return Base32Encoding.ToString(RandomNumberGenerator.GetBytes(20));
    }

    public static string GenerateQrDataUrl(string userName, string secret)
    {
        const string issuer = "Nodivra";

        var label = Uri.EscapeDataString($"{issuer}:{userName}");

        var uri =
            $"otpauth://totp/{label}" +
            $"?secret={secret}" +
            $"&issuer={issuer}" +
            "&algorithm=SHA1" +
            "&digits=6" +
            "&period=30";

        var png = PngByteQRCodeHelper.GetQRCode(uri, QRCodeGenerator.ECCLevel.Q, 8);

        return "data:image/png;base64," + Convert.ToBase64String(png);
    }

    public static bool TryVerify(string secret, string code, out long acceptedStep)
    {
        acceptedStep = -1;

        if(code is null || code.Length != 6 || !code.All(c => c is >= '0' and <= '9'))
        {
            return false;
        }

        var totp = new Totp(Base32Encoding.ToBytes(secret));

        return totp.VerifyTotp(code, out acceptedStep, new VerificationWindow(previous: 1, future: 1));
    }
}
