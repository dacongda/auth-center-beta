using AuthCenter.Services;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace AuthCenter.Models
{
    public class Group : BaseModel
    {
        public bool IsVirtual { get; protected set; }
        /// <summary>
        /// 群组名
        /// </summary>
        [Required]
        public required string Name { get; set; }
        ///<summary>
        ///显示名字
        /// </summary>
        [Required]
        public string DisplayName { get; set; } = "";
        /// <summary>
        /// 默认角色
        /// </summary>
        public string[] DefaultRoles { get; set; } = [];
        /// <summary>
        /// 禁止注册
        /// </summary>
        public bool DisableSignup { get; set; } = false;
        /// <summary>允许批量读取本群组成员的 SSH 公钥。</summary>
        public bool AllowBulkSshKeys { get; set; }
        /// <summary>顶级群组的密码策略，适用于整个组织。</summary>
        public bool RequireInitialPasswordChange { get; set; } = true;
        public string PasswordHashMethod
        {
            get => field;
            set { field = value; PasswordHashMethodProvided = true; }
        } = PasswordHash.DefaultMethod;
        [NotMapped, System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
        public bool PasswordHashMethodProvided { get; private set; }
        [Range(PasswordPolicy.DefaultMinLength, 64)]
        public int PasswordMinLength { get; set; } = PasswordPolicy.DefaultMinLength;
        public string[] PasswordRequiredCharacters { get; set; } = PasswordPolicy.DefaultRequiredCharacters();
        /// <summary>
        /// 上级Id
        /// </summary>
        public int ParentId { get; set; } = 0;
        /// <summary>
        /// 上级链
        /// </summary>
        public string ParentChain { get; set; } = "";
        /// <summary>
        /// 根群组Id
        /// </summary>
        public int? TopId { get; set; } = default(int);
        public int? DefaultApplicationId { get; set; }
        public Application? DefaultApplication { get; set; }
        [NotMapped]
        public List<Group>? Children { get; set; } = [];
        [NotMapped]
        public bool IsLeaf { get; set; }
    }
}
