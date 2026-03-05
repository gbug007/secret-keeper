#include <minix/drivers.h>
#include <minix/driver.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <minix/ds.h>
#include <minix/const.h>
#include <sys/ucred.h>
#include <sys/ioctl.h>
#include "secretkeeper.h"

/*
 * Function prototypes for the secretkeeper driver.
 */
FORWARD _PROTOTYPE( char * secret_name,   
    (void) );
FORWARD _PROTOTYPE( int secret_open,
    (struct driver *d, message *m) );
FORWARD _PROTOTYPE( int secret_close,     
    (struct driver *d, message *m) );
FORWARD _PROTOTYPE( struct device *secret_prepare, 
    (int dev) );
FORWARD _PROTOTYPE( int secret_transfer,  
    (int procnr, int opcode, u64_t position, 
    iovec_t *iov, unsigned nr_req));
FORWARD _PROTOTYPE( void secret_geometry, 
    (struct partition *entry));
FORWARD _PROTOTYPE (int secret_ioctl, 
    (struct driver *d, message *m) );

/* SEF functions and variables. */
FORWARD _PROTOTYPE( void sef_local_startup, (void) );
FORWARD _PROTOTYPE( int sef_cb_init, (int type, sef_init_info_t *info) );
FORWARD _PROTOTYPE( int sef_cb_lu_state_save, (int) );
FORWARD _PROTOTYPE( int lu_state_restore, (void) );

/* Entry points to the secretkeeper driver. */
PRIVATE struct driver secret_tab =
{
    secret_name,
    secret_open,
    secret_close,
    secret_ioctl,
    secret_prepare,
    secret_transfer,
    nop_cleanup,
    secret_geometry,
    nop_alarm,
    nop_cancel,
    nop_select,
    nop_ioctl,
    do_nop,
};

/** Represents the /dev/secretkeeper device. */
PRIVATE struct device secret_device;

typedef struct SecretInfo {
    /* State variable to count the number of times the 
    device has been opened. */
    int open_counter;
    /*who owns the secret*/
    uid_t secret_owner;
    /*buffer to store secret*/
    char secret[SECRET_SIZE];
    int write_pos; /*writing location*/
    int read_pos; /*reading location*/
    int read_flag; /*whether you have read already*/
} SecretInfo;

PRIVATE SecretInfo si; /*current global for secret info*/

PRIVATE char * secret_name(void)
{
    return "secretkeeper";
}

PRIVATE int secret_open(d, m)
    struct driver *d;
    message *m;
{
    int ret;
    int read;
    int write;
    struct ucred proc_cred; /*process credentials*/

    /*get the credentials of the process*/
    if ((ret = getnucred(m->IO_ENDPT, &proc_cred)) != 0) {
        return errno;
    }

    read = m->COUNT & R_BIT; /*read bit*/
    write = m->COUNT & W_BIT; /*write bit*/
    
    if (si.secret_owner == NO_OWNER) {
        if (read && write) {
            /*read-write access makes no sense*/
            return EACCES;
        }
        
        /*set process owner*/
        si.secret_owner = proc_cred.uid;

    } else { /*secret has owner*/
        /*can't write to full secret*/
        if (write) { 
            return ENOSPC;
        } 

        /*try to access someone else's secret*/
        if (si.secret_owner != proc_cred.uid) {
            return EACCES;
        }

    }

    /*read occurred and you haven't read before*/
    if (read && !si.read_flag) {
        si.read_flag = 1;
    }

    /*another successful open*/
    si.open_counter++;
    return OK;
}

PRIVATE int secret_close(d, m)
    struct driver *d;
    message *m;
{
    si.open_counter--; 
    if ((si.open_counter <= 0) && si.read_flag) {
        si.read_flag = 0; /*reset flags and positions*/
        si.read_pos = 0;
        si.write_pos = 0;
        /*reset owner*/
        si.secret_owner = NO_OWNER;
    }
    return OK;
}

PRIVATE int secret_ioctl(d, m)
    struct driver *d;
    message *m;
{
    uid_t grantee; /*uid of new owner of secret*/
    int res;
    if (m->REQUEST == SSGRANT) { 
        /*only SSGRANT is supported*/
        /*set secret owner to user specified in
        message*/
        res = sys_safecopyfrom(
            m->IO_ENDPT, (vir_bytes) m->IO_GRANT,
            0, (vir_bytes) &grantee, sizeof(grantee), D);
        si.secret_owner = grantee;
        return res;
    } else {
        return ENOTTY;
    }
}

/*we don't care about this*/
PRIVATE struct device *secret_prepare(dev)
    int dev;
{
    secret_device.dv_base.lo = 0;
    secret_device.dv_base.hi = 0;
    secret_device.dv_size.lo = SECRET_SIZE;
    secret_device.dv_size.hi = 0;
    return &secret_device;
}

PRIVATE int secret_transfer(proc_nr, opcode, position, iov, nr_req)
    int proc_nr;
    int opcode;
    u64_t position;
    iovec_t *iov;
    unsigned nr_req;
{
    size_t bytes;
    int ret;
    
    switch (opcode)
    {
        case DEV_GATHER_S:
            /*assume you're taking the amount requested*/
            bytes = iov->iov_size; 
            if (iov->iov_size > (si.write_pos - si.read_pos))
                /*if user requests too much space limit read*/
                bytes = si.write_pos - si.read_pos;
            if (bytes <= 0)
                /*don't accept zero or negative bytes*/
                return OK;

            ret = sys_safecopyto(
                proc_nr, /* destination process */
                iov->iov_addr, /* destination buffer */ 
                0, /* offset in source buffer (N/A) */ 
                (vir_bytes) (si.secret + si.read_pos),
                bytes, 
                D);

            si.read_pos += bytes;
            break;
        
        case DEV_SCATTER_S:
            /*assume it's size asked*/
            bytes = iov->iov_size;
            if (iov->iov_size > SECRET_SIZE - si.write_pos)
                /*if user requests too much space, limit*/
                bytes = SECRET_SIZE - si.write_pos;
            if (bytes <= 0) 
                /*don't accept non-positive amounts*/
                return ENOSPC;
            
            ret = sys_safecopyfrom(
                proc_nr, 
                iov->iov_addr, 
                0,
                (vir_bytes) (si.secret + si.write_pos),
                bytes,
                D);

            si.write_pos += bytes;
            break;

        default:
            return EINVAL;
    }

    iov->iov_size -= bytes;
    return ret;
}

PRIVATE void secret_geometry(entry)
    struct partition *entry;
{
    entry->cylinders = 0;
    entry->heads     = 0;
    entry->sectors   = 0;
}

PRIVATE int sef_cb_lu_state_save(int state) {
    /* Save the state. */
    size_t si_size;
    si_size = sizeof(SecretInfo);

    ds_publish_mem("si", &si, si_size, DSF_OVERWRITE);
    return OK;
}

PRIVATE int lu_state_restore() {
    /* Restore the state. */
    size_t si_size;
    PRIVATE SecretInfo si_buf;
    si_size = sizeof(SecretInfo);

    /*retrieve secret information data from data store*/
    ds_retrieve_mem("si", (char *) &si_buf, &si_size);
    ds_delete_mem("si");
    si = si_buf;
    
    return OK;
}

PRIVATE void sef_local_startup()
{
    /*
     * Register init callbacks. Use the same function for all event types
     */
    sef_setcb_init_fresh(sef_cb_init);
    sef_setcb_init_lu(sef_cb_init);
    sef_setcb_init_restart(sef_cb_init);

    /*
     * Register live update callbacks.
     */
    /* - Agree to update immediately when LU is requested in a valid state. */
    sef_setcb_lu_prepare(sef_cb_lu_prepare_always_ready);
    /* - Support live update starting from any standard state. */
    sef_setcb_lu_state_isvalid(sef_cb_lu_state_isvalid_standard);
    /* - Register a custom routine to save the state. */
    sef_setcb_lu_state_save(sef_cb_lu_state_save);

    /* Let SEF perform startup. */
    sef_startup();
}

PRIVATE int sef_cb_init(int type, sef_init_info_t *info)
{
    /* Initialize the hello driver. */
    int do_announce_driver = TRUE;

    si.open_counter = 0;
    si.read_flag = 0; 
    si.read_pos = 0;
    si.write_pos = 0;
    si.secret_owner = NO_OWNER;

    switch(type) {
        case SEF_INIT_FRESH:
            /*printf("%s", HELLO_MESSAGE);*/
        break;

        case SEF_INIT_LU:
            /* Restore the state. */
            lu_state_restore();
            do_announce_driver = FALSE;

            /*printf("%sHey, I'm a new version!\n", HELLO_MESSAGE);*/
        break;

        case SEF_INIT_RESTART:
            /*printf("%sHey, I've just been restarted!\n", HELLO_MESSAGE);*/
        break;
    }

    /* Announce we are up when necessary. */
    if (do_announce_driver) {
        driver_announce();
    }
    

    /* Initialization completed successfully. */
    return OK;
}

PUBLIC int main(int argc, char **argv)
{
    /*
     * Perform initialization.
     */
    sef_local_startup();

    /*
     * Run the main loop.
     */
    driver_task(&secret_tab, DRIVER_STD);
    return OK;
}

