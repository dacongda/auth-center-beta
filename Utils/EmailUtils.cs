using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace AuthCenter.Utils;

public class EmailUtils
{
    // Retained for provider-test callers that still expose a synchronous action.
    public static bool SendEmail(string smtpServer, int port, bool enableSSL, string username, string password, string destination, string subject, string body)
        => SendEmailAsync(smtpServer, port, enableSSL, username, password, destination, subject, body).GetAwaiter().GetResult();

    public static async Task<bool> SendEmailAsync(string smtpServer, int port, bool enableSSL, string username, string password, string destination, string subject, string body,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(username));
        message.To.Add(MailboxAddress.Parse(destination));
        message.Subject = subject;
        message.Body = new BodyBuilder { HtmlBody = body }.ToMessageBody();

        using var client = new SmtpClient();
        await client.ConnectAsync(smtpServer, port, GetSocketOptions(port, enableSSL), cancellationToken).ConfigureAwait(false);
        await client.AuthenticateAsync(username, password, cancellationToken).ConfigureAwait(false);
        await client.SendAsync(message, cancellationToken).ConfigureAwait(false);
        await client.DisconnectAsync(true, cancellationToken).ConfigureAwait(false);
        return true;
    }

    private static SecureSocketOptions GetSocketOptions(int port, bool enableSSL)
        // Old providers ignored this flag and always used Auto. Preserve their implicit TLS (465)
        // and opportunistic STARTTLS behavior when false; true now requires encryption.
        => !enableSSL ? SecureSocketOptions.Auto
            : port == 465 ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls;
}
