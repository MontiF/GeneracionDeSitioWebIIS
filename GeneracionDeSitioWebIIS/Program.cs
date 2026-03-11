using Microsoft.Web.Administration;
using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;

namespace GeneracionDeSitioWebIIS
{
    internal class Program
    {
        private static IConfiguration _configuration;

        static void Main(string[] args)
        {
            // Inicializar la configuración
            BuildConfiguration();

            string siteName;
            string physicalPath;

            while (true)
            {
                Console.WriteLine("Ingrese el nombre del sitio web:");
                siteName = Console.ReadLine();
                if (string.IsNullOrWhiteSpace(siteName))
                {
                    Console.WriteLine("El nombre del sitio web no puede estar vacío.");
                    continue;
                }

                while (true)
                {
                    Console.WriteLine("Ingrese la ruta física del sitio web:");
                    physicalPath = Console.ReadLine();
                    if (string.IsNullOrWhiteSpace(physicalPath) || !Directory.Exists(physicalPath))
                    {
                        Console.WriteLine("Ruta no válida o inexistente.");
                        continue;
                    }
                    break;
                }
                break;
            }

            CreateAndStartIISWebsite(siteName, physicalPath);
        }

        private static void BuildConfiguration()
        {
            // Configuración básica para leer archivos JSON
            var builder = new ConfigurationBuilder()
                .SetBasePath(Directory.GetCurrentDirectory())
                .AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);
            _configuration = builder.Build();
        }

        private static void CreateAndStartIISWebsite(string siteName, string physicalPath)
        {
            using (ServerManager serverManager = new ServerManager())
            {
                if (serverManager.Sites[siteName] != null)
                {
                    Console.WriteLine($"El sitio web '{siteName}' ya existe.");
                    return;
                }

                ApplicationPool appPool = serverManager.ApplicationPools.Add(siteName);
                appPool.ManagedRuntimeVersion = "v4.0";
                appPool.ManagedPipelineMode = ManagedPipelineMode.Integrated;

                try
                {
                    // Obtener el nombre del certificado desde el appsetting.json
                    string certificateName = _configuration["CertificateSettings:CertificateName"] ?? "";
                    byte[] certificateHash = null;

                    StoreLocation[] almacenes = { StoreLocation.LocalMachine, StoreLocation.CurrentUser };

                    foreach (var ubicacion in almacenes)
                    {
                        using (X509Store store = new X509Store(StoreName.My, ubicacion))
                        {
                            store.Open(OpenFlags.ReadOnly);
                            foreach (X509Certificate2 cert in store.Certificates)
                            {
                                if (!string.IsNullOrEmpty(certificateName) &&
                                   ((cert.FriendlyName ?? "").Contains(certificateName, StringComparison.OrdinalIgnoreCase) ||
                                    (cert.Subject ?? "").Contains(certificateName, StringComparison.OrdinalIgnoreCase)))
                                {
                                    certificateHash = cert.GetCertHash();
                                    break;
                                }
                            }
                        }
                        if (certificateHash != null) break;
                    }

                    Site newSite = serverManager.Sites.Add(siteName, "http", "*:80:", physicalPath);
                    newSite.ApplicationDefaults.ApplicationPoolName = siteName;

                    if (certificateHash != null)
                    {
                        newSite.Bindings.Add("*:443:", certificateHash, "My");
                    }
                    else
                    {
                        Console.WriteLine($"No se encontró el certificado '{certificateName}'. Solo se creó el enlace HTTP.");
                    }

                    serverManager.CommitChanges();

                    // Aplicar permisos a la carpeta
                    SetFolderPermissions(physicalPath, siteName);

                    Console.WriteLine($"Sitio '{siteName}' creado. Iniciando...");
                    System.Threading.Thread.Sleep(2000);
                    newSite.Start();
                    Console.WriteLine("Sitio iniciado correctamente.");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error: {ex.Message}");
                }
            }
        }

        private static void SetFolderPermissions(string folderPath, string poolName)
        {
            try
            {
                DirectoryInfo directoryInfo = new DirectoryInfo(folderPath);
                DirectorySecurity directorySecurity = directoryInfo.GetAccessControl();
                string appPoolIdentity = $"IIS AppPool\\{poolName}";

                FileSystemAccessRule accessRule = new FileSystemAccessRule(
                    appPoolIdentity,
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,   //Las carpetas de dentro tambien
                    PropagationFlags.None,
                    AccessControlType.Allow);

                directorySecurity.AddAccessRule(accessRule);
                directoryInfo.SetAccessControl(directorySecurity);
                Console.WriteLine($"Permisos aplicados para {appPoolIdentity}.");
            }
            catch (Exception ex)
            {
                Console.WriteLine("Error de permisos: " + ex.Message);
            }
        }
    }
}