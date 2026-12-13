using AuthCenter.Models;
using AuthCenter.Utils;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using NuGet.Protocol;

namespace AuthCenter.Data
{
    public class AuthCenterDbContext : DbContext
    {
        public AuthCenterDbContext(DbContextOptions<AuthCenterDbContext> options)
            : base(options)
        {
        }

        public DbSet<User> User { get; set; } = default!;
        public DbSet<Application> Application { get; set; } = default!;
        public DbSet<Cert> Cert { get; set; } = default!;
        public DbSet<Group> Group { get; set; } = default!;
        public DbSet<Provider> Provider { get; set; } = default!;
        public DbSet<WebAuthnCredential> WebAuthnCredential { get; set; } = default!;
        public DbSet<UserThirdpartInfo> UserThirdpartInfos { get; set; } = default!;
        public DbSet<UserSession> UserSessions { get; set; } = default!;
        public DbSet<UserSshKey> UserSshKeys { get; set; } = default!;
        public DbSet<UploadFile> UploadFiles { get; set; } = default!;

        public override int SaveChanges()
        {
            ChangeTracker.Entries().Where(e => e.State == EntityState.Added && (e.Entity is BaseModel)).ToList()
                .ForEach(e => ((BaseModel)e.Entity).CreatedAt = DateTime.UtcNow);

            ChangeTracker.Entries().Where(e => e.State == EntityState.Modified && (e.Entity is BaseModel)).ToList()
                .ForEach(e => ((BaseModel)e.Entity).UpdatedAt = DateTime.UtcNow);

            return base.SaveChanges();
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<User>().Property(u => u.SecurityStamp)
                .IsConcurrencyToken().HasDefaultValueSql("replace(gen_random_uuid()::text, '-', '')");

            modelBuilder.Entity<UserSshKey>(key =>
            {
                key.Property(k => k.Name).HasMaxLength(100).HasDefaultValue(string.Empty);
                key.HasIndex(k => new { k.UserId, k.Fingerprint }).IsUnique()
                    .HasDatabaseName("ix_user_ssh_keys_user_id_fingerprint");
                key.HasOne<User>().WithMany().HasForeignKey(k => k.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
            });
            modelBuilder.Entity<Group>().Property(g => g.AllowBulkSshKeys).HasDefaultValue(false);

            // 群组用户一对多关系
            modelBuilder.Entity<Group>()
                .HasMany<User>()
                .WithOne(e => e.Group)
                .HasForeignKey(e => e.GroupId)
                .IsRequired(false);

            // 应用群组一对多
            modelBuilder.Entity<Application>()
                .HasMany<Group>()
                .WithOne(g => g.DefaultApplication)
                .HasForeignKey(g => g.DefaultApplicationId)
                .IsRequired(false);

            // 应用证书多对一关系
            modelBuilder.Entity<Cert>()
                .HasMany<Application>()
                .WithOne(e => e.Cert)
                .HasForeignKey(e => e.CertId)
                .IsRequired(false);

            modelBuilder.Entity<Application>()
                .OwnsMany(e => e.ProviderItems, builder =>
                {
                    builder.ToJson();
                    builder.WithOwner().HasForeignKey(f => f.FakeId);
                });

            modelBuilder.Entity<Application>()
                .OwnsMany(e => e.SamlRedirects, builder =>
                {
                    builder.ToJson();
                    builder.WithOwner().HasForeignKey(f => f.FakeId);
                });

            modelBuilder.Entity<Application>()
                .OwnsMany(e => e.SamlAttributes, builder =>
                {
                    builder.ToJson();
                    builder.WithOwner().HasForeignKey(f => f.FakeId);
                });

            modelBuilder.Entity<Application>()
                .OwnsOne(e => e.Theme, builder =>
                {
                    builder.ToJson();
                });

            modelBuilder.Entity<Application>()
                .OwnsOne(e => e.LoginFormSetting, builder =>
                {
                    builder.ToJson();

                    builder.OwnsOne(b => b.Input);
                    builder.OwnsOne(b => b.LoginPanel);
                    builder.OwnsOne(b => b.LoginBackground);
                    builder.OwnsOne(b => b.FormLogo);
                    builder.OwnsOne(b => b.LoginButton);
                    builder.OwnsOne(b => b.ThirdPartLogin);
                });

            modelBuilder.Entity<Application>()
                .OwnsMany(e => e.LoginMethods, builder =>
                {
                    builder.ToJson();
                    builder.WithOwner().HasForeignKey(f => f.FakeId);
                });

            modelBuilder.Entity<Provider>()
                .OwnsOne(e => e.UserInfoMap, builder =>
                {
                    builder.ToJson();
                });

            base.OnModelCreating(modelBuilder);
        }

        protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
        {
            base.OnConfiguring(optionsBuilder);

            optionsBuilder.ConfigureWarnings(warnings =>
                warnings.Ignore(RelationalEventId.PendingModelChangesWarning)).UseSeeding((context, _) =>
                {
                    var defaultCert = context.Set<Cert>().FirstOrDefault(a => a.Id == 1);
                    if (defaultCert == null)
                    {
                        var newCert = CertUtil.CreateNewCert("default", "RS", 256, 2048, "jwk", $"CN=Auth Center", null);
                        newCert.Id = 0;
                        context.Set<Cert>().Add(newCert);
                        context.SaveChanges();
                    }

                    var defaultGroup = context.Set<Group>().FirstOrDefault(g => g.Name == "built-in");
                    if (defaultGroup == null)
                    {
                        context.Set<Group>().Add(new Group
                        {
                            Id = 0,
                            Name = "built-in",
                            DisplayName = "Built-in Group",
                            DisableSignup = true,
                            DefaultRoles = ["admin"],
                            ParentChain = "built-in"
                        });
                        context.SaveChanges();
                    }

                    var defaultProvider = context.Set<Provider>().FirstOrDefault(a => a.Name == "captcha_default");
                    if (defaultProvider == null)
                    {
                        context.Set<Provider>().Add(new Provider
                        {
                            Id = 0,
                            Name = "captcha_default",
                            Type = "Captcha",
                            SubType = "Default"
                        });
                        context.SaveChanges();
                    }

                    var defaultApp = context.Set<Application>().FirstOrDefault(a => a.Name == "default");
                    if (defaultApp == null)
                    {
                        context.Set<Application>().Add(new Application
                        {
                            Id = 0,
                            Name = "default",
                            DisplayName = "AuthCenter",
                            LogoUrl = "/AuthCenterWideLogo.svg",
                            LogoDarkUrl = "/AuthCenterWideDarkLogo.svg",
                            FaviconUrl = "/AuthCenterLogo.svg",
                            ClientId = Guid.NewGuid().ToString("N"),
                            ClientSecret = Guid.NewGuid().ToString("N"),
                            CertId = 1,
                            ExpiredSecond = 3600 * 24 * 7, // One week
                            AccessExpiredSecond = 3600 * 2, // Two hour
                            GroupIds = [1],
                            Scopes = ["email", "phone"],
                            LoginMethods = [new("password", ""), new("code", "all"), new("passkey", "")],
                            LoginFormSetting = new LoginFormSetting
                            {
                                LoginPanel = new LoginFormSettingItem
                                {
                                    Style = null,
                                    Rule = "right",
                                    Visible = true,
                                },
                                LoginBackground = new LoginFormSettingItem
                                {
                                    Style = null,
                                    Rule = null,
                                    Visible = true,
                                },
                                FormLogo = new LoginFormSettingItem
                                {
                                    Style = null,
                                    Rule = "all",
                                    Visible = true,
                                }
                            },
                            ProviderItems = [new ProviderItem {
                                FakeId = 1,
                                ProviderId = 1,
                                Type = "Captcha",
                                Rule = ["Number"],
                            }]
                        });
                        context.SaveChanges();

                        defaultGroup = context.Set<Group>().FirstOrDefault(g => g.Name == "built-in");
                        defaultGroup!.DefaultApplicationId = 1;
                        context.Set<Group>().Update(defaultGroup);
                        context.SaveChanges();
                    }

                    var defaultUser = context.Set<User>().FirstOrDefault(u => u.Id == "admin");
                    if (defaultUser == null)
                    {
                        context.Set<User>().Add(new User()
                        {
                            Id = "admin",
                            Name = "admin",
                            Password = BCrypt.Net.BCrypt.HashPassword("rootroot"),
                            Roles = ["admin"],
                            GroupId = 1,
                            IsAdmin = true
                        });
                        context.SaveChanges();
                    }

                    context.SaveChanges();
                });
        }
    }
}
