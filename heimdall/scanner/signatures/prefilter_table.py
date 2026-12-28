"""Fragments obligatoires de chaque règle (#327). Fichier généré : ne pas modifier.

Régénérer avec ``python scripts/generate_prefilter.py`` après tout changement de règle.
"""

# ruff: noqa: E501, S105
from __future__ import annotations

from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from heimdall.scanner.signatures.prefilter import Entry

_0 = frozenset({'\t', ' '})
_1 = frozenset({'\t', ' ', ',', '/', ':', ';'})
_2 = frozenset({'\t', ' ', '='})
_3 = frozenset({'\t', ' ', '|'})
_4 = frozenset({'\t"-p', "\t'-p", '\t-p', ' "-p', " '-p", ' -p'})
_5 = frozenset({'\t--body', '\t-b', ' --body', ' -b'})
_6 = frozenset({'\t--u', '\t-u', ' --u', ' -u'})
_7 = frozenset({'\t-keypass', '\t-storepass', ' -keypass', ' -storepass'})
_8 = frozenset({'\t-n', '\t-p', ' -n', ' -p'})
_9 = frozenset({'\t-p', ' -p'})
_10 = frozenset({'\t-p\t', '\t-p ', '\t-p:', '\t/p\t', '\t/p ', '\t/p:', ' -p\t', ' -p ', ' -p:', ' /p\t', ' /p ', ' /p:'})
_11 = frozenset({'\t-u', ' -u'})
_12 = frozenset({'\t-w', ' -w'})
_13 = frozenset({'\t:', ' :'})
_14 = frozenset({'\tkey', ' key'})
_15 = frozenset({'\tpass', ' pass'})
_16 = frozenset({'\tpassword', ' password'})
_17 = frozenset({'\tvalue="', "\tvalue='", ' value="', " value='"})
_18 = frozenset({'\twi-fi', '\twifi', '\twpa', ' wi-fi', ' wifi', ' wpa'})
_19 = frozenset({'\n'})
_20 = frozenset({' api'})
_21 = frozenset({'!', '$', '%', '&', '^'})
_22 = frozenset({'!', '&'})
_23 = frozenset({'!=', '=='})
_24 = frozenset({'"'})
_25 = frozenset({'"', "'"})
_26 = frozenset({'"', "'", ')', ','})
_27 = frozenset({'"', "'", '`'})
_28 = frozenset({'"""', "'''"})
_29 = frozenset({'",', "',"})
_30 = frozenset({'"-', "'-"})
_31 = frozenset({'"\\"', '"\\\'', '\'\\"', "'\\'"})
_32 = frozenset({'"private_key"'})
_33 = frozenset({'$'})
_34 = frozenset({'${'})
_35 = frozenset({'%'})
_36 = frozenset({'%3d', ':', '='})
_37 = frozenset({"&'static\tstr", "&'static str"})
_38 = frozenset({"'"})
_39 = frozenset({'('})
_40 = frozenset({'(', ':', '=', '{'})
_41 = frozenset({'(', '[', '\\', ']\t=', '] =', ']=', '{'})
_42 = frozenset({'(', '[', '{'})
_43 = frozenset({'(mdp)', '(mot de passe)', '(password)', '(pw)'})
_44 = frozenset({')'})
_45 = frozenset({'*', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'})
_46 = frozenset({'*', '_'})
_47 = frozenset({'+=', '?='})
_48 = frozenset({','})
_49 = frozenset({',', ':', '='})
_50 = frozenset({',', ':', '=>', 'and', 'avec', 'et', 'with'})
_51 = frozenset({'-'})
_52 = frozenset({'-', '='})
_53 = frozenset({'-----begin'})
_54 = frozenset({'--passphrase-fd', '--password-stdin', 'base64', 'cryptsetup', 'kinit', 'login', 'passwd'})
_55 = frozenset({'--password-command'})
_56 = frozenset({'--plaintext'})
_57 = frozenset({'--user'})
_58 = frozenset({'->', ':', 'becomes', 'devient', 'est', 'is', 'to', 'was'})
_59 = frozenset({'->', '=>'})
_60 = frozenset({'-a'})
_61 = frozenset({'-k'})
_62 = frozenset({'-p'})
_63 = frozenset({'-passphrase'})
_64 = frozenset({'-u'})
_65 = frozenset({'.'})
_66 = frozenset({'/'})
_67 = frozenset({'/', ':'})
_68 = frozenset({'/user:'})
_69 = frozenset({'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'})
_70 = frozenset({'7z', 'zip'})
_71 = frozenset({'7z\t', '7z ', '7za\t', '7za ', '7zr\t', '7zr '})
_72 = frozenset({':'})
_73 = frozenset({':', '='})
_74 = frozenset({'://'})
_75 = frozenset({'://:'})
_76 = frozenset({'<'})
_77 = frozenset({'<(echo'})
_78 = frozenset({'</'})
_79 = frozenset({'</key>'})
_80 = frozenset({'</name>'})
_81 = frozenset({'<<'})
_82 = frozenset({'<<<'})
_83 = frozenset({'<string>'})
_84 = frozenset({'<value>'})
_85 = frozenset({'='})
_86 = frozenset({'=\\'})
_87 = frozenset({'>'})
_88 = frozenset({'><![cdata['})
_89 = frozenset({'?:'})
_90 = frozenset({'??'})
_91 = frozenset({'@'})
_92 = frozenset({'@(', '@tcp(', '@unix('})
_93 = frozenset({'['})
_94 = frozenset({'\\'})
_95 = frozenset({']'})
_96 = frozenset({'`'})
_97 = frozenset({'a'})
_98 = frozenset({'abia', 'acca', 'akia', 'asia'})
_99 = frozenset({'acc'})
_100 = frozenset({'access-key', 'access_key', 'accesskey', 'api_key', 'apikey', 'encryption-key', 'encryption_key', 'encryptionkey', 'master-key', 'master_key', 'masterkey', 'mdp', 'pass', 'private-key', 'private_key', 'privatekey', 'secret', 'signing-key', 'signing_key', 'signingkey', 'token'})
_101 = frozenset({'access-key', 'access_key', 'accesskey', 'encryption-key', 'encryption_key', 'encryptionkey', 'master-key', 'master_key', 'masterkey', 'mdp', 'pass', 'private-key', 'private_key', 'privatekey', 'signing-key', 'signing_key', 'signingkey'})
_102 = frozenset({'accountkey=', 'sharedaccesskey=', 'sharedaccesssignature='})
_103 = frozenset({'accounts', 'api_keys', 'apikeys', 'comptes', 'credentials', 'creds', 'identifiants', 'logins', 'passwords', 'secrets', 'tokens', 'users'})
_104 = frozenset({'add_user', 'change_password'})
_105 = frozenset({'admin', 'alice', 'bob', 'demo', 'deploy', 'dev', 'guest', 'mysql', 'operator', 'oracle', 'postgres', 'root', 'sa', 'service', 'support', 'test', 'ubuntu', 'user'})
_106 = frozenset({'ahmed', 'alain', 'alex', 'alice', 'andrew', 'anna', 'anne', 'anthony', 'antoine', 'arthur', 'ashley', 'barbara', 'benjamin', 'bernard', 'betty', 'bob', 'brandon', 'brian', 'camille', 'carol', 'catherine', 'celine', 'charles', 'charlie', 'chloe', 'christophe', 'claire', 'daniel', 'dave', 'david', 'edward', 'elizabeth', 'emily', 'emma', 'eric', 'erwan', 'estelle', 'eve', 'fatima', 'florian', 'frank', 'george', 'gregory', 'guillaume', 'hugo', 'ines', 'isabelle', 'jack', 'jacob', 'jacques', 'james', 'jane', 'jason', 'jean', 'jeffrey', 'jennifer', 'jessica', 'john', 'joshua', 'julia', 'julie', 'justin', 'karen', 'karim', 'kevin', 'larry', 'laura', 'laurent', 'lea', 'linda', 'lisa', 'louis', 'lucas', 'manon', 'maria', 'marie', 'marine', 'martine', 'mary', 'mathieu', 'matthew', 'maxime', 'mehdi', 'michael', 'michel', 'mike', 'mohamed', 'nancy', 'nathalie', 'nathan', 'nicholas', 'nicolas', 'olivier', 'patricia', 'patrick', 'paul', 'philippe', 'pierre', 'quentin', 'richard', 'robert', 'romain', 'ronald', 'ryan', 'sam', 'sandra', 'sarah', 'scott', 'sebastien', 'sophie', 'stephane', 'stephen', 'susan', 'sylvie', 'theo', 'thomas', 'timothy', 'tom', 'vincent', 'william', 'yasmine'})
_107 = frozenset({'aiza'})
_108 = frozenset({'alias'})
_109 = frozenset({'api key'})
_110 = frozenset({'api key', 'api-key', 'api_key', 'apikey', 'mdp', 'mot de passe', 'passwd', 'password', 'secret', 'token'})
_111 = frozenset({'api-key', 'api_key', 'apikey'})
_112 = frozenset({'api-key', 'api_key', 'apikey', 'bindpw', 'masterauth', 'mdp', 'passphrase', 'passwd', 'password', 'requirepass', 'rootpw', 'secret', 'token'})
_113 = frozenset({'api-key', 'api_key', 'apikey', 'mdp', 'passcode', 'passphrase', 'passwd', 'password', 'pwd', 'secret', 'token'})
_114 = frozenset({'api-key', 'apikey', 'pass', 'secret', 'token'})
_115 = frozenset({'api-key', 'apikey', 'passphrase', 'passwd', 'password', 'secret', 'token'})
_116 = frozenset({'api-key"', "api-key'", 'apikey"', "apikey'", 'passwd"', "passwd'", 'password"', "password'", 'secret"', "secret'", 'token"', "token'"})
_117 = frozenset({'api_key', 'apikey', 'passwd', 'password', 'secret', 'token'})
_118 = frozenset({'api_key%22%20%3a%20%22', 'api_key%22%20%3a%22', 'api_key%22%3a%20%22', 'api_key%22%3a%22', 'apikey%22%20%3a%20%22', 'apikey%22%20%3a%22', 'apikey%22%3a%20%22', 'apikey%22%3a%22', 'passwd%22%20%3a%20%22', 'passwd%22%20%3a%22', 'passwd%22%3a%20%22', 'passwd%22%3a%22', 'password%22%20%3a%20%22', 'password%22%20%3a%22', 'password%22%3a%20%22', 'password%22%3a%22', 'secret%22%20%3a%20%22', 'secret%22%20%3a%22', 'secret%22%3a%20%22', 'secret%22%3a%22', 'token%22%20%3a%20%22', 'token%22%20%3a%22', 'token%22%3a%20%22', 'token%22%3a%22'})
_119 = frozenset({'apikey', 'passwd', 'password', 'secret', 'token'})
_120 = frozenset({'app_key', 'appkey', 'psw', 'pw'})
_121 = frozenset({'arg', 'env'})
_122 = frozenset({'argon2', 'bcrypt', 'blake2b', 'blake2s', 'md5', 'pbkdf2', 'scrypt', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha_1', 'sha_224', 'sha_256', 'sha_384', 'sha_512'})
_123 = frozenset({'as', 'by'})
_124 = frozenset({'assword'})
_125 = frozenset({'auth'})
_126 = frozenset({'auth', 'cred'})
_127 = frozenset({'auth', 'jwt', 'remember', 'sess', 'sid'})
_128 = frozenset({'auth=', 'jwt=', 'sess-id=', 'sess=', 'sess_id=', 'session-id=', 'session=', 'session_id=', 'sessionid=', 'sid=', 'token='})
_129 = frozenset({'auth_basic', 'basic_auth', 'credentials', 'creds', 'identifiants', 'sp_addlogin'})
_130 = frozenset({'auth_pass', 'authpass', 'become_pass', 'becomepass'})
_131 = frozenset({'authenticate'})
_132 = frozenset({'authorization'})
_133 = frozenset({'avec', 'par', 'with'})
_134 = frozenset({'aws'})
_135 = frozenset({'aws_secret_key', 'secret_access_key'})
_136 = frozenset({'b'})
_137 = frozenset({'basic', 'bearer'})
_138 = frozenset({'basic_auth', 'basicauth'})
_139 = frozenset({'bcrypt.checkpw', 'bcrypt.hashpw'})
_140 = frozenset({'bcrypt.compare', 'bcrypt.hash'})
_141 = frozenset({'begin'})
_142 = frozenset({'bindpw', 'masterauth', 'password', 'requirepass'})
_143 = frozenset({'buildah\t', 'buildah ', 'docker\t', 'docker ', 'helm\t', 'helm ', 'podman\t', 'podman ', 'skopeo\t', 'skopeo '})
_144 = frozenset({'by'})
_145 = frozenset({'cargo'})
_146 = frozenset({'case'})
_147 = frozenset({'check_password', 'checkpassword'})
_148 = frozenset({'cl'})
_149 = frozenset({'cl', 'code', 'key', 'mot de passe'})
_150 = frozenset({'cl', 'jeton', 'token'})
_151 = frozenset({'cle-api', 'cle-privee', 'cle-secrete', 'cle_api', 'cle_privee', 'cle_secrete', 'cleapi', 'cleprivee', 'clesecrete'})
_152 = frozenset({'code-pin', 'code_pin', 'codepin', 'pin-code', 'pin_code', 'pincode'})
_153 = frozenset({'community'})
_154 = frozenset({'compte'})
_155 = frozenset({'compte', 'login', 'user'})
_156 = frozenset({'config'})
_157 = frozenset({'configure'})
_158 = frozenset({'connect'})
_159 = frozenset({'connexion'})
_160 = frozenset({'contrase'})
_161 = frozenset({'convertto-securestring'})
_162 = frozenset({'convertto-securestring', 'mdp', 'mot de passe', 'passcode', 'passphrase', 'passwd', 'password'})
_163 = frozenset({'cookie'})
_164 = frozenset({'cookie_parser', 'cookieparser'})
_165 = frozenset({'create'})
_166 = frozenset({'create_cipher', 'create_decipher', 'createcipher', 'createdecipher'})
_167 = frozenset({'create_hmac', 'createhmac'})
_168 = frozenset({'create_superuser', 'create_user'})
_169 = frozenset({'credential'})
_170 = frozenset({'credential', 'httpbasicauth', 'httpdigestauth', 'passwordauthentication'})
_171 = frozenset({'credentials::new'})
_172 = frozenset({'crypt'})
_173 = frozenset({'cryptsetup', 'kinit', 'login', 'passwd', 'sudo'})
_174 = frozenset({'csvsource', 'datarow', 'inlinedata', 'parametrize', 'testcase'})
_175 = frozenset({'curl\t', 'curl '})
_176 = frozenset({"d'"})
_177 = frozenset({'default'})
_178 = frozenset({'define', 'env', 'property', 'put', 'set'})
_179 = frozenset({'docker'})
_180 = frozenset({'dop_v1_'})
_181 = frozenset({'echo'})
_182 = frozenset({'echo', 'printf'})
_183 = frozenset({'else', 'or'})
_184 = frozenset({'est', 'is'})
_185 = frozenset({'est', 'is', 'tait', 'was'})
_186 = frozenset({'eyj'})
_187 = frozenset({'fernet'})
_188 = frozenset({'ftp'})
_189 = frozenset({'generate_password_hash'})
_190 = frozenset({'getconnection'})
_191 = frozenset({'getconnection(', 'ldap_bind('})
_192 = frozenset({'gh'})
_193 = frozenset({'gho_', 'ghp_', 'ghr_', 'ghs_', 'ghu_'})
_194 = frozenset({'github_pat_'})
_195 = frozenset({'glpat-'})
_196 = frozenset({'hf_'})
_197 = frozenset({'hmac.new'})
_198 = frozenset({'htpasswd'})
_199 = frozenset({'http\t', 'http ', 'https\t', 'https ', 'xh\t', 'xh '})
_200 = frozenset({'https://hooks.slack.com/services/', 'https://hooks.slack.com/triggers/', 'https://hooks.slack.com/workflows/'})
_201 = frozenset({'id="', "id='", 'key="', "key='", 'name="', "name='"})
_202 = frozenset({'identified'})
_203 = frozenset({'in'})
_204 = frozenset({'jeton'})
_205 = frozenset({'jwt.decode', 'jwt.encode', 'jwt.sign', 'jwt.verify'})
_206 = frozenset({'kennwort'})
_207 = frozenset({'key', 'mdp', 'pass', 'pwd', 'secret', 'token'})
_208 = frozenset({'key', 'name'})
_209 = frozenset({'key', 'pass', 'secret', 'token'})
_210 = frozenset({'key=', 'passwd=', 'password=', 'pwd=', 'token='})
_211 = frozenset({'keytool'})
_212 = frozenset({'ldap_bind'})
_213 = frozenset({'ldapadd', 'ldapdelete', 'ldapmodify', 'ldappasswd', 'ldapsearch', 'ldapwhoami'})
_214 = frozenset({'le', 'mon', 'my', 'son', 'the', 'votre', 'your'})
_215 = frozenset({'lftp'})
_216 = frozenset({'load'})
_217 = frozenset({'log_in', 'login'})
_218 = frozenset({'login'})
_219 = frozenset({'login\t', 'login '})
_220 = frozenset({'make_password'})
_221 = frozenset({'mc'})
_222 = frozenset({'mdp'})
_223 = frozenset({'mdp', 'mot de passe'})
_224 = frozenset({'mdp', 'mot de passe', 'passcode', 'password'})
_225 = frozenset({'mdp', 'mot de passe', 'password'})
_226 = frozenset({'mdp', 'mot de passe', 'password', 'pwd'})
_227 = frozenset({'mdp', 'mot de passe', 'password', 'secret', 'token'})
_228 = frozenset({'mongo\t', 'mongo ', 'mongodump\t', 'mongodump ', 'mongoexport\t', 'mongoexport ', 'mongoimport\t', 'mongoimport ', 'mongorestore\t', 'mongorestore ', 'mongosh\t', 'mongosh '})
_229 = frozenset({'mot de passe'})
_230 = frozenset({'mot de passe', 'mot de-passe', 'mot de_passe', 'mot depasse', 'mot-de passe', 'mot-de-passe', 'mot-de_passe', 'mot-depasse', 'mot_de passe', 'mot_de-passe', 'mot_de_passe', 'mot_depasse', 'motde passe', 'motde-passe', 'motde_passe', 'motdepasse'})
_231 = frozenset({'mot_de_passe', 'mot_depasse', 'motde_passe', 'motdepasse'})
_232 = frozenset({'motdepasse'})
_233 = frozenset({'mysql'})
_234 = frozenset({'mysqli'})
_235 = frozenset({'net'})
_236 = frozenset({'npm_'})
_237 = frozenset({'openssl\t', 'openssl '})
_238 = frozenset({'pass'})
_239 = frozenset({'pass', 'pwd', 'secret', 'token'})
_240 = frozenset({'pass="$(echo', 'pass=$(echo', "pass='$(echo", 'password="$(echo', 'password=$(echo', "password='$(echo", 'secret="$(echo', 'secret=$(echo', "secret='$(echo", 'token="$(echo', 'token=$(echo', "token='$(echo"})
_241 = frozenset({'passcode'})
_242 = frozenset({'passphrase'})
_243 = frozenset({'passwd'})
_244 = frozenset({'password'})
_245 = frozenset({'password', 'secret'})
_246 = frozenset({'password_hash', 'password_verify'})
_247 = frozenset({'passwort'})
_248 = frozenset({'pbkdf2'})
_249 = frozenset({'pdo'})
_250 = frozenset({'pre-shared-key'})
_251 = frozenset({'private key block-----', 'private key-----'})
_252 = frozenset({'private key-----'})
_253 = frozenset({'psexec'})
_254 = frozenset({'psk'})
_255 = frozenset({'pw'})
_256 = frozenset({'pwd'})
_257 = frozenset({'pypi-'})
_258 = frozenset({'rabbitmqctl'})
_259 = frozenset({'radius', 'tacacs'})
_260 = frozenset({'rclone'})
_261 = frozenset({'rdesktop', 'xfreerdp'})
_262 = frozenset({'redis-cli\t', 'redis-cli '})
_263 = frozenset({'rk_live_', 'rk_test_', 'sk_live_', 'sk_test_'})
_264 = frozenset({'rootpw'})
_265 = frozenset({'s'})
_266 = frozenset({'scrypt'})
_267 = frozenset({'secret'})
_268 = frozenset({'secret', 'token'})
_269 = frozenset({'send'})
_270 = frozenset({'sequelize'})
_271 = frozenset({'set'})
_272 = frozenset({'set_api_key', 'set_apikey', 'set_mot_de_passe', 'set_mot_depasse', 'set_motde_passe', 'set_motdepasse', 'set_password', 'set_secret', 'set_token', 'setapi_key', 'setapikey', 'setmot_de_passe', 'setmot_depasse', 'setmotde_passe', 'setmotdepasse', 'setpassword', 'setsecret', 'settoken'})
_273 = frozenset({'set_var("', "set_var('", 'setvar("', "setvar('"})
_274 = frozenset({'setenv'})
_275 = frozenset({'setx'})
_276 = frozenset({'sg.'})
_277 = frozenset({'shpat_'})
_278 = frozenset({'sign_in', 'signin'})
_279 = frozenset({'sign_with', 'signwith'})
_280 = frozenset({'signed_string', 'signedstring'})
_281 = frozenset({'sk-'})
_282 = frozenset({'sk-ant-'})
_283 = frozenset({'smbclient'})
_284 = frozenset({'snmp-server'})
_285 = frozenset({'ssh-keygen'})
_286 = frozenset({'sshpass'})
_287 = frozenset({'su\t', 'su '})
_288 = frozenset({'sudo\t', 'sudo '})
_289 = frozenset({'tochararray'})
_290 = frozenset({'token'})
_291 = frozenset({'type="password', "type='password", 'type=password'})
_292 = frozenset({'use'})
_293 = frozenset({'user'})
_294 = frozenset({'useradd'})
_295 = frozenset({'usermod'})
_296 = frozenset({'value'})
_297 = frozenset({'value"', "value'"})
_298 = frozenset({'vault'})
_299 = frozenset({'whsec_'})
_300 = frozenset({'wifi\t', 'wifi ', 'wlan\t', 'wlan '})
_301 = frozenset({'wifi.'})
_302 = frozenset({'with'})
_303 = frozenset({'x-access-token', 'x-api-key', 'x-auth-token', 'x-vault-token'})
_304 = frozenset({'xapp-', 'xwfp-'})
_305 = frozenset({'xoxa-', 'xoxb-', 'xoxp-', 'xoxr-', 'xoxs-'})
_306 = frozenset({'xoxe.'})
_307 = frozenset({'ya29.'})
_308 = frozenset({'{'})
_309 = frozenset({'|'})
_310 = frozenset({'||'})
_311 = frozenset({'}'})

#: Par règle : empreinte de sa regex, condition nécessaire, suite du nom testable.
CONDITIONS: Final[dict[str, Entry]] = {
    "aws_access_key_id": ("8ec6e17528f04eab", (_98,), False),
    "aws_secret_access_key": ("3fd10098d352ac9b", (_135, _73,), False),
    "gcp_service_account_private_key": ("ca29236cd19a7a64", (_252, _32, _53, _72, _24,), False),
    "azure_connection_string": ("935423b6f8ff1904", (_102,), False),
    "stripe_secret_key": ("ded39fb04998ee02", (_263,), False),
    "slack_token": ("1b84ba7c0681fefe", (_305,), False),
    "slack_app_token": ("214ec7be8360c992", (_304,), False),
    "slack_rotating_token": ("65142e04cbdc81fc", (_306,), False),
    "slack_webhook_url": ("a075f9c2e1be1e24", (_200, _66,), False),
    "github_classic_pat": ("93cdcc29f7a77b4f", (_193,), False),
    "github_fine_grained_pat": ("7f53797b4eb87b0a", (_194,), False),
    "jwt": ("5c1e730037168428", (_186, _65,), False),
    "service_gitlab": ("aec63a77e1b34e69", (_195,), False),
    "service_google_api": ("c46ace5e7dce1bb5", (_107,), False),
    "service_google_oauth": ("899f1ae59624b4f0", (_307,), False),
    "service_npm": ("22d996af2c6adde2", (_236,), False),
    "service_stripe_webhook": ("f8325e4060b21397", (_299,), False),
    "service_digitalocean": ("faa7e9134af4ba93", (_180,), False),
    "service_shopify": ("9943b3e48fd0cc8e", (_277,), False),
    "service_anthropic": ("bd7239647d7724ad", (_282,), False),
    "service_openai": ("f1f4ec6ac0b89673", (_281,), False),
    "service_sendgrid": ("351b2f14343b6a64", (_276, _65,), False),
    "service_huggingface": ("d8762e6404ae1eea", (_196,), False),
    "service_pypi": ("55c1271acc587f28", (_257,), False),
    "url_password": ("b192f42fb6547c0e", (_74, _91, _72,), False),
    "authorization_header": ("be1dc48ff96399d7", (_132, _137, _73, _0,), False),
    "credential_double_quoted": ("338bdde97a0ce530", (_24, _36, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,), (_169,),),), True),
    "credential_single_quoted": ("5d0f095d6e91e151", (_38, _36, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,), (_169,),),), True),
    "credential_unquoted": ("b22584d2dcd5f755", (_36, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "credential_backtick": ("f3d971be148f99b8", (_96, _73, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "mysql_cli_password": ("950ad406b155e9bf", (_233, _4,), False),
    "sql_identified_by": ("c7e8fbefce85efa0", (_202, _144, _25, _0,), False),
    "set_password_call": ("38ae34d75ee88005", (_272, _39, _25,), False),
    "credential_triple_quoted": ("e05cba141aba521f", (_28, _73, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "context_comparison": ("e242ee30eda6dd4b", (_23, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "context_reversed_comparison": ("688c62c13ce1d326", (_23, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_wrapped": ("fabcc97483d1d21f", (_25, _40, _41, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "context_fallback": ("f671d8c6c2c5b9a4", (_25, _40, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),), ((_48,), (_183, _0,), (_90,), (_310,), (_89,), (_13, _0,),),), True),
    "context_shell_default": ("d094a6256f4ed4db", (_311, _52, _69, ((_34, _73, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), (_34, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),),),), False),
    "context_spaced_literal": ("7b2ae17f11090818", (_69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),), ((_25, _0,), (_86,),),), True),
    "cli_listed_option": ("8666970f3296fd2f", (_115, _51, _69, ((_48, _25,), (_51, _0,),),), False),
    "cli_password_option": ("0f1bba7e56aabaa7", (_0, _69, ((_294, _9,), (_295, _9,), (_285, _8,), (_9, _70,), (_253, _9,), (_293, _235, _0,), (_7, _211,), (_63,), (_157, _268, _271, _134, _0,), (_117, _121, _0,),),), False),
    "cli_echo_pipe": ("acf7fe13bb18ab10", (_54, _182, _309, _0, _69,), False),
    "context_connect_call": ("26de962950830477", (_48, _39, _25, _69, ((_190,), (_234,), (_158,), (_168,), (_249,), (_212,), (_188,), (_270,), (_171,), (_170,), (_126, _85,),),), False),
    "context_subscript": ("bb02e5cce9499e97", (_95, _93, _85, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_escaped_json": ("d695af2e683b2d51", (_94, _72, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_here_document": ("ab3247ede93128d1", (_69, ((_81, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), (_173, _82,),),), False),
    "context_named_element": ("9c25440cb218d594", (_201, _78, _87, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_yaml_tag": ("e8cc4393ea2ab2cc", (_72, _22, _0, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_url_without_user": ("09e02d1a2588c23c", (_75, _91, _69,), False),
    "context_tool_value": ("c9646b90dd282757", (_69, ((_0, ((_213, _12,), (_228, _9,), (_56, _264, _0,), (_245, _0, _69,), (_146, _239, _203, _33, _0,), (_161,),),), (_283, _11, _35,), (_215, _11, _48,), (_129, _0, ((_67,), (_29, _25,),),), (_240, _0,), (_254, _85,), (_273, _209, _29,), (_124, _269, _0,), (_110, ((_72, _46,), (_72, _46,), (_82,), (_84, _87,),),), (_119, _311, _308, _85,), (_223, _0,), (_177, _116, _30, _85,),),), False),
    "context_connection_part": ("a7800acfc49a88a7", (_210, _27, _69,), False),
    "context_account_table": ("7d7519e7e72b1f80", (_103, _73, _69,), False),
    "context_commented": ("3192fb972a5e3d1c", (_19, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_percent_encoded": ("a79d2983b1452913", (_118, _69,), False),
    "context_jdbc_call": ("b7783bdc15efa1bd", (_191, _48, _25, _69,), False),
    "context_value_name": ("3a2b5e115c607906", (_296, _208, _100, _73, _69,), False),
    "context_table_cell": ("747779c0bddfb470", (_69, ((_110,), (_255, _73,), (_303, _72,),),), False),
    "context_html_password": ("932d1630ed39e6ec", (_291, _17, _25, _69,), False),
    "context_secret_call": ("353de4d4059a2412", (_39, _27, _69, ((_205,), (_140,), (_139,), (_167,), (_197,), (_166,), (_164,), (_187,), (_248,), (_266,), (_147,), (_189,), (_220,), (_279,), (_280,), (_289, _216, _65, _39,), (_301, _141,), (_172,), (_246,), (_217,), (_278,), (_131,), (_138,),),), False),
    "context_prose": ("da1b17350ca47acd", (_185, _0, _69, ((_244,), (_243,), (_242,), (_229,), (_222,), (_267,), (_290,), (_109,), (_20, _148,),),), False),
    "context_directive": ("8282a8e4d335cfb5", (_112, _0, _69,), True),
    "context_pgpass": ("bb2ca8a6b409b08b", (_72, _45,), False),
    "context_cookie": ("25f52c482033c1ef", (_163, _128, _49, _69,), False),
    "context_name_value": ("bfaf94636010be1e", (_296, _208, _73, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), False),
    "context_call_pair": ("3c9a31daa79844b7", (_178, _48, _39, _25, _69, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "context_xml_element": ("a21d59a43345f8d7", (_87, _76, ((((_244,), (_243,), (_256,), (_267,), (_290,), (_111,), (_230,), (_232,), (_151,), (_204,), (_247,), (_206,), (_160, _97,), (_152,), (_125,),),), (_101,),),), True),
    "cli_curl_user": ("ed8e5bd9143450f0", (_175, _64, _72,), False),
    "cli_netrc": ("51d317b2d7cb667f", (_244, _218, _0,), False),
    "cli_setx": ("c13758b447dfc433", (_275, _207, _0,), False),
    "cli_openssl": ("818b685cc41a05aa", (_237, _61, _0,), False),
    "cli_sshpass": ("58fd6ae89f1ac06f", (_286, _62, _0,), False),
    "cli_container_login": ("e4ece5f011659d9a", (_219, _143, _62, _0,), False),
    "cli_redis": ("9da02694e7e13081", (_262, _60, _0,), False),
    "cli_htpasswd": ("5252118b8a849d60", (_198, _136, _51, _0,), False),
    "cli_sudo_stdin": ("7d8280168b4eaaad", (_288, _182, _309, _265, _51, _0,), False),
    "context_command_value": ("9d0f6c97e73bd60c", (_69, ((_2, ((_113, _0, ((_274,), (_271,), (_156, _271, _0,),),), (_218, _145, _0,), (_258, _104, _0,), (_68, _292, _235, _0,), (_260, _15,), (_202, _302, _123, _0,), (_267, _271, _5, _192, _0,), (_55, _181, _2,),),), (_199, _60, _72, _0,), (_113, ((_47,), (_83, _79,), (_88,),),), (_241, _73,),),), False),
    "context_value_first": ("4e2bb93726374f11", (_162, _25, _69,), False),
    "context_sentence_value": ("c64af4a03bf7c5a5", (_69, ((_0, _58, ((_244,), (_238,), (_229,), (_222,), (_241,), (_18, _149,),),), (((_224, _184, _214, _0,), (_43, _3,),),),),), False),
    "context_short_name": ("1c4814bc711f9d2c", (_120, _73, _69,), False),
    "context_nested_value": ("31cc7becba8af61c", (_113, _69, ((_72, _25, _42,), (_84, _80,), (_96, _73,), (_297, _72, _48, _25,), (_31, _48, _25,), (_37, _85, _72, _24,),),), False),
    "cli_user_password": ("da8dae94fbb284ae", (_6, _62, _0, _69,), False),
    "context_option_value": ("9ea220d22d289c04", (_69, ((_114, _51, _2,), (_57, _72, _2,), (_72, ((_99, _265,), (_218,), (_154,), (_159,),),), (_16, _300, _0,), (((_9, _71,), (_298, _218, _0,), (_108, _271, _221, _0,), (_284, _153, _0,), (_267, _179, _165, _82, _0,), (_261, _10,), (_82, _287,), (_250, _0,), (_259, _14, _0,), (_155, _256, _0,),),), (_130, _2,), (_226, _59, _0,), (_227, _44, _39, _73,), (_77, _238, _51, _0,), (_176, _150, _73, _0,), (_142, _0, _27,), (_225, _133, _0,),),), False),
    "context_dsn": ("5a5dd5fdae3bcf5b", (_92, _72, _25, _69,), False),
    "context_near_literal": ("e17ddab20e0b6da7", (_113, _25, _69,), False),
    "context_bare_account": ("dee113b79dee5303", (_69, ((_91, _72, _65,), (_21, _1, ((_105,), (_91, _65,),),),),), False),
    "context_person_account": ("b41024b7bfc671dc", (_106, _72, _69,), False),
    "context_account_pair": ("d1c23de9d921cacc", (_25, _21, _69, ((_72,), (_25, _50,),), ((_105,), (_91, _65,),),), False),
    "context_hashed_literal": ("288466c19592743a", (_122, _39, _25, _21, _69,), False),
    "context_session_cookie": ("91b7edba967a0ea8", (_163, _127, _73, _69,), False),
    "context_test_case": ("6758d5b38be1dc01", (_174, _25, _69, ((_244,), (_243,), (_256, _26,), (_222,), (_231,),),), False),
    "pem_private_key": ("c0dd46d4425a2895", (_251, _53,), False),
}
