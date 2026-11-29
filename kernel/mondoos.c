// SPDX-License-Identifier: GPL-2.0-only
/*
 * MondoOS - etat de la plateforme expose dans /sys/kernel/mondoos/
 *
 * Lecture seule. Ces valeurs viennent du noyau lui-meme : un programme en espace
 * utilisateur (Centre MondoOS, mondoctl, mondo-health) n'a pas a les deduire de
 * sources indirectes.
 *
 *   abi                  version du format de ce repertoire
 *   release              version du noyau MondoOS
 *   secure_boot          1 si le micrologiciel a demarre en Secure Boot
 *   module_sig_enforced  1 si seuls les modules signes peuvent etre charges
 *   init_on_alloc        1 si la memoire allouee est remise a zero
 *   init_on_free         1 si la memoire liberee est effacee
 *   tainted              masque de contamination du noyau (voir taint.rst)
 *   integrity            "ok" ou "degraded: <raisons>"
 */

#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/panic.h>
#include <linux/secure_boot.h>
#include <linux/sysfs.h>
#include <linux/utsname.h>

#define MONDOOS_ABI 1

/*
 * Contaminations qui signifient qu'un code non verifie a tourne ou que l'etat du
 * noyau n'est plus fiable. W (avertissement), I (contournement micrologiciel) ou
 * L (blocage logiciel) restent des signaux de diagnostic, pas d'integrite.
 */
#define MONDOOS_TAINT_INTEGRITY					\
	(BIT(TAINT_PROPRIETARY_MODULE) | BIT(TAINT_FORCED_MODULE) |	\
	 BIT(TAINT_FORCED_RMMOD) | BIT(TAINT_USER) | BIT(TAINT_DIE) |	\
	 BIT(TAINT_BAD_PAGE) | BIT(TAINT_MACHINE_CHECK) |		\
	 BIT(TAINT_OOT_MODULE) | BIT(TAINT_UNSIGNED_MODULE) |		\
	 BIT(TAINT_OVERRIDDEN_ACPI_TABLE) | BIT(TAINT_TEST))

static bool mondoos_secure_boot(void)
{
	return arch_get_secureboot();
}

static ssize_t abi_show(struct kobject *kobj, struct kobj_attribute *attr,
			char *buf)
{
	return sysfs_emit(buf, "%d\n", MONDOOS_ABI);
}

static ssize_t release_show(struct kobject *kobj, struct kobj_attribute *attr,
			    char *buf)
{
	return sysfs_emit(buf, "%s\n", init_utsname()->release);
}

static ssize_t secure_boot_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", mondoos_secure_boot());
}

static ssize_t module_sig_enforced_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", is_module_sig_enforced());
}

static ssize_t init_on_alloc_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", want_init_on_alloc(GFP_KERNEL));
}

static ssize_t init_on_free_show(struct kobject *kobj,
				 struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", want_init_on_free());
}

static ssize_t tainted_show(struct kobject *kobj, struct kobj_attribute *attr,
			    char *buf)
{
	return sysfs_emit(buf, "%lu\n", get_taint());
}

static ssize_t integrity_show(struct kobject *kobj,
			      struct kobj_attribute *attr, char *buf)
{
	const char *sep = ": ";
	int len;

	if (mondoos_secure_boot() && is_module_sig_enforced() &&
	    !(get_taint() & MONDOOS_TAINT_INTEGRITY))
		return sysfs_emit(buf, "ok\n");

	len = sysfs_emit(buf, "degraded");
	if (!mondoos_secure_boot()) {
		len += sysfs_emit_at(buf, len, "%ssecure_boot", sep);
		sep = ",";
	}
	if (!is_module_sig_enforced()) {
		len += sysfs_emit_at(buf, len, "%smodule_sig", sep);
		sep = ",";
	}
	if (get_taint() & MONDOOS_TAINT_INTEGRITY)
		len += sysfs_emit_at(buf, len, "%stainted", sep);
	len += sysfs_emit_at(buf, len, "\n");
	return len;
}

static struct kobj_attribute abi_attr = __ATTR_RO(abi);
static struct kobj_attribute release_attr = __ATTR_RO(release);
static struct kobj_attribute secure_boot_attr = __ATTR_RO(secure_boot);
static struct kobj_attribute module_sig_enforced_attr =
	__ATTR_RO(module_sig_enforced);
static struct kobj_attribute init_on_alloc_attr = __ATTR_RO(init_on_alloc);
static struct kobj_attribute init_on_free_attr = __ATTR_RO(init_on_free);
static struct kobj_attribute tainted_attr = __ATTR_RO(tainted);
static struct kobj_attribute integrity_attr = __ATTR_RO(integrity);

static struct attribute *mondoos_attrs[] = {
	&abi_attr.attr,
	&release_attr.attr,
	&secure_boot_attr.attr,
	&module_sig_enforced_attr.attr,
	&init_on_alloc_attr.attr,
	&init_on_free_attr.attr,
	&tainted_attr.attr,
	&integrity_attr.attr,
	NULL,
};

static const struct attribute_group mondoos_group = {
	.attrs = mondoos_attrs,
};

static int __init mondoos_sysfs_init(void)
{
	struct kobject *kobj;
	int ret;

	kobj = kobject_create_and_add("mondoos", kernel_kobj);
	if (!kobj)
		return -ENOMEM;

	ret = sysfs_create_group(kobj, &mondoos_group);
	if (ret) {
		kobject_put(kobj);
		return ret;
	}

	pr_info("mondoos: plateforme MondoOS, ABI %d, integrite %s\n",
		MONDOOS_ABI,
		mondoos_secure_boot() && is_module_sig_enforced() ? "verifiee" :
								     "degradee");
	return 0;
}
late_initcall(mondoos_sysfs_init);
