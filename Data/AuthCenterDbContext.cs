using AuthCenter.Models;
using AuthCenter.Services;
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
        public IQueryable<Group> PhysicalGroups => Group.Where(g => !g.IsVirtual);
        public DbSet<VirtualGroup> VirtualGroups { get; set; } = default!;
        public DbSet<Provider> Provider { get; set; } = default!;
        public DbSet<FeatureChange> FeatureChanges { get; set; } = default!;
        public DbSet<SystemSetting> SystemSettings { get; set; } = default!;
        public DbSet<PaymentBinding> PaymentBindings { get; set; } = default!;
        public DbSet<PaymentTicket> PaymentTickets { get; set; } = default!;
        public DbSet<PaymentEvent> PaymentEvents { get; set; } = default!;
        public DbSet<PaymentProduct> PaymentProducts { get; set; } = default!;
        public DbSet<PaymentOrder> PaymentOrders { get; set; } = default!;
        public DbSet<PaymentNotification> PaymentNotifications { get; set; } = default!;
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
            modelBuilder.Entity<PaymentBinding>().HasOne<Application>().WithMany()
                .HasForeignKey(b => b.ApplicationId).OnDelete(DeleteBehavior.Restrict);
            modelBuilder.Entity<PaymentBinding>().HasOne<Provider>().WithMany()
                .HasForeignKey(b => b.ProviderId).OnDelete(DeleteBehavior.Restrict);
            modelBuilder.Entity<PaymentBinding>().HasIndex(b => b.CallbackId).IsUnique();
            modelBuilder.Entity<PaymentOrder>().HasIndex(o => o.CheckoutTokenHash).IsUnique();
            modelBuilder.Entity<PaymentTicket>().HasIndex(t => t.OrderNo);
            modelBuilder.Entity<PaymentOrder>().HasIndex(o => new { o.ApplicationId, o.AppOrderNo }).IsUnique()
                .HasFilter("app_order_no IS NOT NULL").HasDatabaseName("ux_payment_orders_application_id_app_order_no");
            modelBuilder.Entity<PaymentOrder>().HasIndex(o => new { o.Status, o.UpdatedAt });
            modelBuilder.Entity<PaymentOrder>().HasIndex(o => o.CreatedAt);
            modelBuilder.Entity<PaymentNotification>().HasIndex(n => n.OrderNo).IsUnique();
            modelBuilder.Entity<PaymentNotification>().HasIndex(n => new { n.DeliveredAt, n.NextAttemptAt });
            modelBuilder.Entity<SystemSetting>(setting =>
            {
                setting.HasKey(s => s.Id);
                setting.Property(s => s.Id).ValueGeneratedNever();
                setting.Property(s => s.AllowUserChoice).HasDefaultValue(false);
                setting.HasOne(s => s.DefaultLoginGroup).WithMany().HasForeignKey(s => s.DefaultLoginGroupId)
                    .OnDelete(DeleteBehavior.SetNull);
            });
            modelBuilder.Entity<User>().Property(u => u.SecurityStamp)
                .IsConcurrencyToken().HasDefaultValueSql("replace(gen_random_uuid()::text, '-', '')");
            modelBuilder.Entity<User>().Property(u => u.PasswordHashMethod).HasDefaultValue(PasswordHash.DefaultMethod);
            modelBuilder.Entity<User>().Property(u => u.PasswordIsInitial).HasDefaultValue(false);

            modelBuilder.Entity<UserSshKey>(key =>
            {
                key.Property(k => k.Name).HasMaxLength(100).HasDefaultValue(string.Empty);
                key.HasIndex(k => new { k.UserId, k.Fingerprint }).IsUnique()
                    .HasDatabaseName("ix_user_ssh_keys_user_id_fingerprint");
                key.HasOne<User>().WithMany().HasForeignKey(k => k.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
            });
            modelBuilder.Entity<Group>(group =>
            {
                group.Property(g => g.AllowBulkSshKeys).HasDefaultValue(false);
                group.Property(g => g.RequireInitialPasswordChange).HasDefaultValue(true);
                group.Property(g => g.PasswordHashMethod).HasDefaultValue(PasswordHash.DefaultMethod);
                group.Property(g => g.PasswordMinLength).HasDefaultValue(PasswordPolicy.DefaultMinLength);
                group.Property(g => g.PasswordRequiredCharacters).HasDefaultValueSql("ARRAY['uppercase','lowercase','digit','special']::text[]");
                group.HasDiscriminator(g => g.IsVirtual).HasValue<Group>(false).HasValue<VirtualGroup>(true);
                group.HasIndex(g => g.Name).IsUnique().HasFilter("NOT is_virtual");
            });
            modelBuilder.Entity<Application>().Property(a => a.VirtualGroupIds)
                .IsRequired().HasDefaultValueSql("'{}'::integer[]");
            modelBuilder.Entity<VirtualGroup>(group =>
            {
                group.Property(g => g.RootGroupId).HasColumnName("virtual_parent_id");
                group.HasIndex(g => new { g.RootGroupId, g.Name }).IsUnique().HasFilter("is_virtual");
                group.HasOne(g => g.RootGroup).WithMany().HasForeignKey(g => g.RootGroupId).OnDelete(DeleteBehavior.Restrict);
            });
            modelBuilder.Entity<User>().Property(u => u.VirtualGroupIds).HasDefaultValueSql("'{}'::integer[]");
            modelBuilder.Entity<User>().HasIndex(u => u.VirtualGroupIds).HasMethod("gin");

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

            modelBuilder.Entity<Application>()
                .OwnsMany(e => e.GroupRoleRules, builder => builder.ToJson());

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

                    var defaultGroup = context.Set<Group>().FirstOrDefault(g => !g.IsVirtual && g.Name == ManagementScope.BuiltInName);
                    if (defaultGroup == null)
                    {
                        defaultGroup = new Group
                        {
                            Name = ManagementScope.BuiltInName,
                            DisplayName = "Built-in Group",
                            DisableSignup = true,
                            ParentChain = ManagementScope.BuiltInName
                        };
                        context.Set<Group>().Add(defaultGroup);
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
                        defaultApp = new Application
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
                            GroupIds = [defaultGroup.Id],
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
                        };
                        context.Set<Application>().Add(defaultApp);
                        defaultGroup.DefaultApplication = defaultApp;
                        context.SaveChanges();
                    }

                    var defaultUser = context.Set<User>().FirstOrDefault(u => u.Id == "admin");
                    if (defaultUser == null)
                    {
                        defaultUser = new User
                        {
                            Id = "admin",
                            Name = "admin",
                            PasswordIsInitial = true,
                            GroupId = defaultGroup.Id,
                            IsAdmin = true
                        };
                        PasswordHash.Create(PasswordPolicy.BootstrapPassword, defaultGroup.PasswordHashMethod).ApplyTo(defaultUser);
                        context.Set<User>().Add(defaultUser);
                        context.SaveChanges();
                    }
                    else if (!defaultUser.PasswordIsInitial && PasswordPolicy.IsBootstrapPassword(defaultUser))
                    {
                        defaultUser.PasswordIsInitial = true;
                        defaultUser.SecurityStamp = Guid.NewGuid().ToString("N");
                        context.Set<UserSession>().Where(s => s.UserId == defaultUser.Id).ExecuteDelete();
                    }

                    context.SaveChanges();
                });
        }
    }
}
