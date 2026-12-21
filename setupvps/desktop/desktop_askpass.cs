using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

// OpenSSH supplies the prompt in argv and reads the answer from a private stdout pipe.
internal static class DesktopAskpass
{
    private static bool Accepts(string prompt, string kind, string target)
    {
        prompt = prompt.Trim().Replace('\\', '/');
        target = target.Replace('\\', '/');
        switch (kind)
        {
            case "password":
                return prompt == target + "'s password:";
            case "read":
                return prompt == "Enter passphrase:"
                    || prompt == "Enter passphrase for \"" + target + "\":";
            case "key":
                // sshconnect2 formats the key filename in its prompt with %.100s.
                byte[] filename = Encoding.UTF8.GetBytes(target);
                string shortened = Encoding.UTF8.GetString(filename, 0, Math.Min(100, filename.Length));
                return prompt == "Enter passphrase for " + target + ":"
                    || prompt == "Enter passphrase for key '" + target + "':"
                    || prompt == "Enter passphrase for key '" + shortened + "':";
            case "create":
                return prompt == "Enter passphrase (empty for no passphrase):"
                    || prompt == "Enter passphrase for \"" + target + "\" (empty for no passphrase):"
                    || prompt == "Enter same passphrase again:";
            default:
                return false;
        }
    }

    public static int Main(string[] args)
    {
        if (args.Length != 1 || !Console.IsOutputRedirected ||
            !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("SSH_ASKPASS_PROMPT")))
            return 1;
        string kind = Environment.GetEnvironmentVariable("SETUPVPS_ASKPASS_KIND");
        string target = Environment.GetEnvironmentVariable("SETUPVPS_ASKPASS_TARGET") ?? "";
        string encoded = Environment.GetEnvironmentVariable("SETUPVPS_ASKPASS_DATA");
        if (String.IsNullOrEmpty(encoded) || !Accepts(args[0], kind, target))
            return 1;
        byte[] answer = null;
        try
        {
            answer = ProtectedData.Unprotect(Convert.FromBase64String(encoded), null,
                DataProtectionScope.CurrentUser);
            using (Stream output = Console.OpenStandardOutput())
            {
                output.Write(answer, 0, answer.Length);
                output.WriteByte(10);
            }
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
        finally
        {
            if (answer != null)
                Array.Clear(answer, 0, answer.Length);
        }
    }
}
