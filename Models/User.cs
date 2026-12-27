using AuthCenter.Services;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using System.Xml.Serialization;

namespace AuthCenter.Models
{
    [PrimaryKey(nameof(Id))]
    [Index(nameof(Email), IsUnique = true)]
    [Index(nameof(Phone), IsUnique = true)]
    public class User : BaseModelWithoutId
    {
        /// <summary>
        /// 用户名
        /// </summary>
        [Required]
        public string Name { get; set; } = string.Empty;
        /// <summary>
        /// 用户编号/ID
        /// </summary>
        [Required]
        public string Id { get; set; } = string.Empty;
        /// <summary>
        /// 用户头像
        /// </summary>
        public string Avatar { get; set; } = string.Empty;
        /// <summary>
        /// 用户角色
        /// </summary>
        public string[] Roles { get; set; } = [];
        // <summary>
        /// 是否为管理员
        /// </summary>
        public bool IsAdmin { get; set; } = false;
        /// <summary>
        /// 所属群组
        /// </summary>
        public int? GroupId { get; set; }
        /// <summary>由虚拟群组管理接口维护，按 ID 升序去重。</summary>
        [XmlIgnore, System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
        public int[] VirtualGroupIds { get; private set; } = [];
        /// <summary>
        /// 电子邮件
        /// </summary>
        public string? Email { get; set; }
        /// <summary>
        /// 是否已认证
        /// </summary>
        public bool EmailVerified { get; set; }
        /// <summary>
        /// 电话
        /// </summary>
        public string? Phone { get; set; }
        /// <summary>
        /// 电话是否已认证
        /// </summary>
        public bool PhoneVerified { get; set; }
        /// <summary>
        /// 密码
        /// </summary>
        [XmlIgnore]
        [System.Text.Json.Serialization.JsonIgnore]
        [Newtonsoft.Json.JsonIgnore]
        public string? Password { get; set; }

        [XmlIgnore, System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
        public string PasswordHashMethod { get; set; } = PasswordHash.DefaultMethod;

        [XmlIgnore, System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
        public string? PasswordSalt { get; set; }

        /// <summary>当前密码由管理员设置，尚未经用户更换。</summary>
        [XmlIgnore, System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
        public bool PasswordIsInitial { get; set; }

        /// <summary>账号凭证世代。安全状态变化时旋转；绝不由客户端绑定或对外序列化。</summary>
        [XmlIgnore]
        [System.Text.Json.Serialization.JsonIgnore]
        [Newtonsoft.Json.JsonIgnore]
        public string SecurityStamp { get; set; } = Guid.NewGuid().ToString("N");
        /// <summary>
        /// 偏好MFA类型
        /// </summary>
        [XmlIgnore]
        public string PreferredMfaType { get; set; } = "";
        /// <summary>
        /// Totp 密钥
        /// </summary>
        [XmlIgnore]
        [System.Text.Json.Serialization.JsonIgnore]
        [Newtonsoft.Json.JsonIgnore]
        public string TotpSecret { get; set; } = "";
        /// <summary>
        /// 是否启用邮件MFA
        /// </summary>
        [XmlIgnore]
        public bool EnableEmailMfa { get; set; } = false;
        /// <summary>
        /// 是否启用手机MFA
        /// </summary>
        /// [XmlIgnore]
        public bool EnablePhoneMfa { get; set; } = false;
        /// <summary>
        /// 是否启用TotpMfa
        /// </summary>
        [XmlIgnore]
        public bool EnableTotpMfa { get; set; } = false;
        /// <summary>
        /// 救援代码
        /// </summary>
        [XmlIgnore]
        [System.Text.Json.Serialization.JsonIgnore]
        [Newtonsoft.Json.JsonIgnore]
        public string RecoveryCode { get; set; } = "";
        /// <summary>
        /// 登陆错误冻结时间
        /// </summary>
        /// [XmlIgnore]
        public DateTime? ForzenLoginUntil { get; set; }
        /// <summary>
        /// 是否禁用
        /// </summary>
        public bool IsForbidden { get; set; } = false;
        [XmlIgnore]
        public Group? Group { get; set; }
        [NotMapped]
        [XmlIgnore]

        public int LoginApplication { get; set; } = 0;

        public bool VerifyPassword(string password)
        {
            return PasswordHash.Verify(this, password);
        }

        public User GetMaskedUser()
        {
            return new User
            {
                Id = Id,
                Name = Name,
                Avatar = Avatar,
                Roles = Roles,
                IsAdmin = IsAdmin,
                Email = Email,
                EmailVerified = EmailVerified,
                Phone = Phone,
                PhoneVerified = PhoneVerified,
                IsForbidden = IsForbidden,
                CreatedAt = CreatedAt,
                UpdatedAt = UpdatedAt,
            };
        }
    }
}
